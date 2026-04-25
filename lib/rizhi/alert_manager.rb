require 'concurrent'
require 'securerandom'
require 'json'
require 'set'
require 'yaml'

module Rizhi
  class ExactMatcher
    def self.match?(alert_value, condition_value)
      alert_value.to_s == condition_value.to_s
    end
  end

  class RegexMatcher
    def self.match?(alert_value, condition)
      pattern = condition[:pattern] || condition[:value]
      return false unless pattern
      
      regex = Regexp.new(pattern, Regexp::IGNORECASE)
      alert_value.to_s =~ regex
    rescue RegexpError
      false
    end
  end

  class RangeMatcher
    def self.match?(alert_value, condition)
      return false unless alert_value.is_a?(Numeric)
      
      min = condition[:min]
      max = condition[:max]
      
      result = true
      result = result && alert_value >= min if min
      result = result && alert_value <= max if max
      result
    end
  end

  class RuleMatcher
    MATCHERS = {
      exact: ExactMatcher,
      regex: RegexMatcher,
      range: RangeMatcher
    }.freeze

    def self.match?(alert, condition)
      field = condition[:field] || :message
      operator = (condition[:operator] || 'regex').to_sym
      
      alert_value = extract_alert_value(alert, field)
      return false if alert_value.nil?
      
      matcher = MATCHERS[operator] || RegexMatcher
      matcher.match?(alert_value, condition)
    end

    def self.extract_alert_value(alert, field)
      field = field.to_sym
      
      case field
      when :message
        alert[:message]
      when :type
        alert[:type]
      when :metric
        alert[:metric]
      when :severity
        alert[:severity]
      when :service
        alert[:service]
      when :value
        alert[:value]
      else
        alert[field] || alert.dig(:context, :log_entry, :parsed, field)
      end
    end
  end

  class AlertManager
    CLEANUP_INTERVAL = 60
    REDIS_RULES_KEY = 'rizhi:root_cause_rules'

    DEFAULT_ROOT_CAUSE_RULES = [
      {
        name: 'database_connection_pool_exhaustion',
        display_name: '数据库连接池耗尽',
        enabled: true,
        window: 60,
        severity: 'critical',
        conditions: [
          {
            type: 'threshold',
            metric: 'error_count',
            field: 'message',
            operator: 'regex',
            pattern: '502'
          },
          {
            type: 'anomaly',
            metric: 'duration',
            field: 'message',
            operator: 'regex',
            pattern: 'timeout|超时'
          },
          {
            type: 'threshold',
            metric: 'query_duration',
            field: 'message',
            operator: 'regex',
            pattern: 'slow_query|慢查询'
          }
        ]
      }
    ].freeze
    
    def initialize(config, logger, redis_store = nil)
      @config = config
      @logger = logger
      @redis_store = redis_store
      @alerting_config = @config[:alerting] || {}
      
      @deduplication_window = @alerting_config[:deduplication_window] || 300
      @aggregation_window = @alerting_config[:aggregation_window] || 60
      @max_aggregated_alerts = @alerting_config[:max_aggregated_alerts] || 10
      
      root_cause_config = @alerting_config[:root_cause_detection] || {}
      @root_cause_enabled = root_cause_config[:enabled] != false
      @root_cause_window = root_cause_config[:window] || 60
      
      compression_config = @alerting_config[:alert_compression] || {}
      @compression_enabled = compression_config[:enabled] != false
      @compression_window = compression_config[:window] || 300
      
      @root_cause_rules = Concurrent::Map.new
      @root_cause_tracker = Concurrent::Map.new
      
      @recent_alerts = Concurrent::Map.new
      @pending_aggregations = Concurrent::Map.new
      @compression_tracker = Concurrent::Map.new
      
      @last_cleanup = Concurrent::AtomicFixnum.new(Time.now.to_i)
      @lock = Mutex.new
      @rules_lock = Mutex.new
      
      @channels = initialize_channels
      
      load_rules
    end

    def process(alerts)
      return if alerts.empty?
      
      alerts.each do |alert|
        next unless valid_alert?(alert)
        
        if @root_cause_enabled
          root_cause_alert = detect_root_cause(alert)
          if root_cause_alert
            suppress_original_alerts(root_cause_alert)
            aggregate(root_cause_alert)
            next
          end
        end
        
        if @compression_enabled
          compressed = compress_alert(alert)
          next if compressed
        end
        
        deduplicated = deduplicate(alert)
        next if deduplicated
        
        aggregate(alert)
      end
      
      send_pending_aggregations
    end

    def reload_rules
      @rules_lock.synchronize do
        load_rules
        @root_cause_tracker.clear
        @logger.info('Root cause rules reloaded successfully')
        true
      end
    rescue => e
      @logger.error("Failed to reload rules: #{e.message}")
      false
    end

    def get_rules
      @root_cause_rules.values.map { |rule| rule.to_h }
    end

    def add_rule(rule_data)
      @rules_lock.synchronize do
        rule_name = rule_data[:name] || rule_data['name']
        return false unless rule_name
        
        rule = normalize_rule(rule_data)
        @root_cause_rules[rule_name] = OpenStruct.new(rule)
        
        save_rules_to_redis if @redis_store
        
        @logger.info("Rule added: #{rule_name}")
        true
      end
    end

    def remove_rule(rule_name)
      @rules_lock.synchronize do
        if @root_cause_rules.key?(rule_name)
          @root_cause_rules.delete(rule_name)
          save_rules_to_redis if @redis_store
          @logger.info("Rule removed: #{rule_name}")
          true
        else
          false
        end
      end
    end

    def set_redis_store(redis_store)
      @redis_store = redis_store
      reload_rules
    end

    private

    def initialize_channels
      channels = {}
      channel_configs = @alerting_config[:channels] || {}
      
      if channel_configs[:email] && channel_configs[:email][:enabled]
        channels[:email] = EmailChannel.new(channel_configs[:email], @logger)
      end
      
      if channel_configs[:dingtalk] && channel_configs[:dingtalk][:enabled]
        channels[:dingtalk] = DingTalkChannel.new(channel_configs[:dingtalk], @logger)
      end
      
      if channel_configs[:wework] && channel_configs[:wework][:enabled]
        channels[:wework] = WeWorkChannel.new(channel_configs[:wework], @logger)
      end
      
      channels
    end

    def valid_alert?(alert)
      alert.is_a?(Hash) && alert[:id] && alert[:message]
    end

    def load_rules
      rules = {}
      
      config_rules = load_rules_from_config
      config_rules.each do |rule|
        rules[rule[:name]] = OpenStruct.new(rule)
      end
      
      redis_rules = load_rules_from_redis
      redis_rules.each do |rule|
        rules[rule[:name]] = OpenStruct.new(rule)
      end
      
      if rules.empty?
        DEFAULT_ROOT_CAUSE_RULES.each do |rule|
          rules[rule[:name]] = OpenStruct.new(rule)
        end
      end
      
      @root_cause_rules = Concurrent::Map.new
      rules.each do |name, rule|
        @root_cause_rules[name] = rule
      end
      
      @logger.info("Loaded #{@root_cause_rules.size} root cause rules")
    end

    def load_rules_from_config
      rules_config = @alerting_config.dig(:root_cause_detection, :rules)
      return [] unless rules_config
      
      rules_config.map do |rule_data|
        normalize_rule(rule_data)
      end.compact
    end

    def load_rules_from_redis
      return [] unless @redis_store
      
      redis_client = @redis_store.instance_variable_get(:@client)
      return [] unless redis_client
      
      rules_json = redis_client.get(REDIS_RULES_KEY)
      return [] unless rules_json
      
      begin
        rules = JSON.parse(rules_json, symbolize_names: true)
        rules.map { |rule| normalize_rule(rule) }
      rescue JSON::ParserError => e
        @logger.error("Failed to parse rules from Redis: #{e.message}")
        []
      end
    end

    def save_rules_to_redis
      return unless @redis_store
      
      redis_client = @redis_store.instance_variable_get(:@client)
      return unless redis_client
      
      rules = @root_cause_rules.values.map do |rule|
        rule.to_h
      end
      
      redis_client.set(REDIS_RULES_KEY, rules.to_json)
      @logger.debug("Saved #{rules.size} rules to Redis")
    end

    def normalize_rule(rule_data)
      return nil unless rule_data[:name] || rule_data['name']
      
      name = rule_data[:name] || rule_data['name']
      
      {
        name: name,
        display_name: rule_data[:display_name] || rule_data['display_name'] || name,
        enabled: rule_data[:enabled] != false && rule_data['enabled'] != false,
        window: rule_data[:window] || rule_data['window'] || @root_cause_window,
        severity: rule_data[:severity] || rule_data['severity'] || 'critical',
        conditions: normalize_conditions(rule_data[:conditions] || rule_data['conditions'] || [])
      }
    end

    def normalize_conditions(conditions)
      conditions.map do |cond|
        {
          type: cond[:type] || cond['type'],
          metric: cond[:metric] || cond['metric'],
          field: (cond[:field] || cond['field'] || 'message').to_sym,
          operator: (cond[:operator] || cond['operator'] || 'regex').to_sym,
          pattern: cond[:pattern] || cond['pattern'],
          value: cond[:value] || cond['value'],
          min: cond[:min] || cond['min'],
          max: cond[:max] || cond['max']
        }
      end
    end

    def detect_root_cause(alert)
      now = Time.now.to_i
      
      @root_cause_rules.each_pair do |rule_name, rule|
        next unless rule.enabled
        
        matched_conditions = []
        
        rule.conditions.each do |condition|
          if RuleMatcher.match?(alert, condition)
            matched_conditions << condition
          end
        end
        
        next if matched_conditions.empty?
        
        tracked_alerts = nil
        
        @root_cause_tracker.compute(rule_name) do |old_tracker|
          tracker = old_tracker || {
            conditions_met: {},
            first_seen: now,
            alerts_by_condition: {}
          }
          
          matched_conditions.each do |condition|
            condition_key = condition_key(condition)
            tracker[:conditions_met][condition_key] = now
            tracker[:alerts_by_condition][condition_key] ||= []
            tracker[:alerts_by_condition][condition_key] << alert
            
            window = rule.window || @root_cause_window
            tracker[:alerts_by_condition][condition_key].select! do |a|
              (now - (a[:timestamp]&.to_i || now)) <= window
            end
          end
          
          all_conditions_met = rule.conditions.all? do |condition|
            condition_key = condition_key(condition)
            last_met = tracker[:conditions_met][condition_key]
            window = rule.window || @root_cause_window
            
            last_met && (now - last_met <= window) &&
              tracker[:alerts_by_condition][condition_key]&.any?
          end
          
          if all_conditions_met
            tracked_alerts = tracker[:alerts_by_condition].values.flatten.uniq { |a| a[:id] }
            { conditions_met: {}, first_seen: now, alerts_by_condition: {} }
          else
            tracker
          end
        end
        
        if tracked_alerts
          return create_root_cause_alert(rule, tracked_alerts)
        end
      end
      
      nil
    end

    def condition_key(condition)
      "#{condition[:type]}:#{condition[:metric]}:#{condition[:field]}"
    end

    def create_root_cause_alert(rule, original_alerts)
      {
        id: SecureRandom.uuid,
        type: 'root_cause',
        rule_name: rule.name,
        display_name: rule.display_name,
        service: 'system',
        severity: rule.severity || 'critical',
        message: "根因事件: #{rule.display_name} (聚合了 #{original_alerts.size} 条相关告警)",
        value: original_alerts.size,
        timestamp: Time.now,
        context: {
          original_alerts: original_alerts.map do |a|
            {
              id: a[:id],
              type: a[:type],
              message: a[:message],
              service: a[:service]
            }
          end
        }
      }
    end

    def suppress_original_alerts(root_cause_alert)
      original_alerts = root_cause_alert.dig(:context, :original_alerts) || []
      original_alerts.each do |alert_info|
        key = "suppressed:#{alert_info[:id]}"
        @recent_alerts[key] = Time.now.to_i
      end
      @logger.info("根因事件 #{root_cause_alert[:display_name]} 已聚合 #{original_alerts.size} 条告警")
    end

    def compress_alert(alert)
      return false unless timeout_alert?(alert)
      
      interface_key = extract_interface_key(alert)
      return false unless interface_key
      
      now = Time.now.to_i
      compressed = false
      summary_update = nil
      
      @compression_tracker.compute(interface_key) do |old_tracker|
        if old_tracker
          window = @compression_window
          
          if now - old_tracker[:first_seen] <= window
            old_tracker[:count] += 1
            old_tracker[:last_seen] = now
            
            if old_tracker[:count] > 1
              compressed = true
              
              if old_tracker[:count] % 5 == 0 || old_tracker[:count] == 2
                summary_update = create_summary_alert(alert, old_tracker[:count])
              end
            end
            
            old_tracker
          else
            {
              count: 1,
              first_seen: now,
              last_seen: now,
              first_alert: alert
            }
          end
        else
          {
            count: 1,
            first_seen: now,
            last_seen: now,
            first_alert: alert
          }
        end
      end
      
      if summary_update
        @logger.debug("发送摘要更新: 接口 #{interface_key} 累计超时 #{summary_update[:context][:total_count]} 次")
        aggregate(summary_update)
      end
      
      if compressed
        @logger.debug("告警已压缩: #{alert[:message]} (接口: #{interface_key})")
      end
      
      compressed
    end

    def timeout_alert?(alert)
      message = alert[:message] || ''
      metric = alert[:metric].to_s
      
      metric == 'duration' ||
        message.include?('timeout') ||
        message.include?('超时') ||
        message.include?('504') ||
        message.include?('502')
    end

    def extract_interface_key(alert)
      context = alert[:context] || {}
      log_entry = context[:log_entry] || {}
      parsed = log_entry[:parsed] || {}
      
      path = parsed[:path]
      method = parsed[:method]
      service = alert[:service] || 'unknown'
      
      if path && method
        "#{service}:#{method}:#{normalize_path(path)}"
      elsif path
        "#{service}:#{normalize_path(path)}"
      else
        nil
      end
    end

    def normalize_path(path)
      path.gsub(/\/\d+/, '/:id')
          .gsub(/\/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/i, '/:uuid')
          .gsub(/\/[a-f0-9]{24}/i, '/:objectid')
    end

    def create_summary_alert(original_alert, count)
      {
        id: SecureRandom.uuid,
        type: 'summary_update',
        service: original_alert[:service],
        severity: original_alert[:severity],
        message: "摘要更新: 接口超时累计 #{count} 次",
        timestamp: Time.now,
        context: {
          original_alert_id: original_alert[:id],
          total_count: count,
          interface: extract_interface_key(original_alert)
        }
      }
    end

    def deduplicate(alert)
      key = deduplication_key(alert)
      now = Time.now.to_i
      
      if @recent_alerts.key?("suppressed:#{alert[:id]}")
        @logger.debug("Alert suppressed by root cause: #{alert[:message]}")
        return true
      end
      
      maybe_cleanup(now)
      
      deduplicated = false
      
      @recent_alerts.compute(key) do |old_value|
        if old_value && (now - old_value < @deduplication_window)
          deduplicated = true
          old_value
        else
          now
        end
      end
      
      if deduplicated
        @logger.debug("Alert deduplicated: #{alert[:message]}")
        return true
      end
      
      false
    end

    def deduplication_key(alert)
      service = alert[:service] || 'unknown'
      type = alert[:type] || 'unknown'
      severity = alert[:severity] || 'unknown'
      
      "#{service}:#{type}:#{severity}:#{alert[:message][0..100]}"
    end

    def aggregate(alert)
      service = alert[:service] || 'unknown'
      key = "#{service}:#{alert[:severity]}"
      
      now = Time.now.to_i
      
      aggregation_to_send = nil
      
      @pending_aggregations.compute(key) do |old_aggregation|
        if old_aggregation
          old_aggregation[:alerts] << alert
          old_aggregation[:last_seen] = now
          
          if old_aggregation[:alerts].size >= @max_aggregated_alerts
            aggregation_to_send = old_aggregation
            Concurrent::NULL
          else
            old_aggregation
          end
        else
          {
            service: service,
            severity: alert[:severity],
            alerts: [alert],
            first_seen: now,
            last_seen: now
          }
        end
      end
      
      send_aggregation(key, aggregation_to_send) if aggregation_to_send
    end

    def send_pending_aggregations
      now = Time.now.to_i
      
      aggregations_to_send = []
      
      @pending_aggregations.each_pair do |key, aggregation|
        if now - aggregation[:first_seen] >= @aggregation_window
          sent = false
          
          @pending_aggregations.compute(key) do |current_aggregation|
            if current_aggregation && current_aggregation[:first_seen] == aggregation[:first_seen]
              aggregations_to_send << [key, current_aggregation]
              sent = true
              Concurrent::NULL
            else
              current_aggregation
            end
          end
          
          break if sent
        end
      end
      
      aggregations_to_send.each do |key, aggregation|
        send_aggregation(key, aggregation)
      end
    end

    def maybe_cleanup(now)
      last_cleanup = @last_cleanup.value
      
      return unless now - last_cleanup >= CLEANUP_INTERVAL
      
      @lock.synchronize do
        current_last_cleanup = @last_cleanup.value
        return unless now - current_last_cleanup >= CLEANUP_INTERVAL
        
        cleanup_expired_entries(now)
        @last_cleanup.value = now
      end
    end

    def cleanup_expired_entries(now)
      @logger.debug('Cleaning up expired entries...')
      
      expired_keys = []
      
      @recent_alerts.each_pair do |key, last_seen|
        if now - last_seen > @deduplication_window * 2
          expired_keys << key
        end
      end
      
      expired_keys.each do |key|
        @recent_alerts.delete(key)
      end
      
      @logger.debug("Cleaned up #{expired_keys.size} expired entries from recent_alerts") unless expired_keys.empty?
      
      expired_compression_keys = []
      @compression_tracker.each_pair do |key, tracker|
        if now - tracker[:last_seen] > @compression_window * 2
          expired_compression_keys << key
        end
      end
      
      expired_compression_keys.each do |key|
        @compression_tracker.delete(key)
      end
      
      @logger.debug("Cleaned up #{expired_compression_keys.size} expired entries from compression_tracker") unless expired_compression_keys.empty?
      
      expired_root_cause_keys = []
      @root_cause_tracker.each_pair do |key, tracker|
        if tracker[:first_seen] && (now - tracker[:first_seen] > @root_cause_window * 2)
          expired_root_cause_keys << key
        end
      end
      
      expired_root_cause_keys.each do |key|
        @root_cause_tracker.delete(key)
      end
      
      @logger.debug("Cleaned up #{expired_root_cause_keys.size} expired entries from root_cause_tracker") unless expired_root_cause_keys.empty?
    end

    def send_aggregation(key, aggregation)
      return if aggregation[:alerts].empty?
      
      service = aggregation[:service]
      severity = aggregation[:severity]
      alerts = aggregation[:alerts]
      
      aggregated_alert = build_aggregated_alert(service, severity, alerts)
      
      @channels.each do |name, channel|
        next unless channel.enabled?
        
        if channel.supports_severity?(severity)
          begin
            channel.send(aggregated_alert)
            @logger.info("Alert sent to #{name}: #{aggregated_alert[:message][0..100]}")
          rescue => e
            @logger.error("Failed to send alert to #{name}: #{e.message}")
            @logger.error(e.backtrace.join("\n")) if e.backtrace
          end
        end
      end
    end

    def build_aggregated_alert(service, severity, alerts)
      count = alerts.size
      first_alert = alerts.first
      
      unique_messages = alerts.map { |a| a[:message] }.uniq
      
      context_snippets = alerts.first(5).map do |alert|
        extract_context_snippet(alert)
      end.compact
      
      if first_alert[:type] == 'root_cause'
        return build_root_cause_alert(first_alert, alerts)
      end
      
      if first_alert[:type] == 'summary_update'
        return build_summary_update_alert(first_alert, alerts)
      end
      
      {
        id: SecureRandom.uuid,
        aggregated: true,
        count: count,
        service: service,
        severity: severity,
        type: first_alert[:type],
        message: "#{count} alerts for #{service} (#{severity}): #{unique_messages.first}",
        details: {
          unique_messages: unique_messages.first(10),
          first_seen: alerts.map { |a| a[:timestamp] }.min,
          last_seen: alerts.map { |a| a[:timestamp] }.max
        },
        context: {
          snippets: context_snippets
        },
        timestamp: Time.now
      }
    end

    def build_root_cause_alert(root_cause_alert, alerts)
      original_alerts = root_cause_alert.dig(:context, :original_alerts) || []
      
      {
        id: root_cause_alert[:id],
        aggregated: true,
        root_cause: true,
        rule_name: root_cause_alert[:rule_name],
        display_name: root_cause_alert[:display_name],
        service: root_cause_alert[:service],
        severity: root_cause_alert[:severity],
        type: root_cause_alert[:type],
        message: "[根因事件] #{root_cause_alert[:display_name]}",
        details: {
          aggregated_alerts_count: original_alerts.size,
          original_alerts: original_alerts,
          first_seen: root_cause_alert[:timestamp]
        },
        timestamp: root_cause_alert[:timestamp]
      }
    end

    def build_summary_update_alert(summary_alert, alerts)
      {
        id: summary_alert[:id],
        aggregated: true,
        summary_update: true,
        service: summary_alert[:service],
        severity: summary_alert[:severity],
        type: summary_alert[:type],
        message: "[摘要更新] #{summary_alert[:message]}",
        details: {
          total_count: summary_alert.dig(:context, :total_count),
          interface: summary_alert.dig(:context, :interface),
          original_alert_id: summary_alert.dig(:context, :original_alert_id)
        },
        timestamp: summary_alert[:timestamp]
      }
    end

    def extract_context_snippet(alert)
      return nil unless alert[:context] && alert[:context][:log_entry]
      
      log_entry = alert[:context][:log_entry]
      
      {
        raw_line: log_entry[:raw_line]&.slice(0, 500),
        source: log_entry[:source],
        service: log_entry[:service],
        parsed: log_entry[:parsed]&.slice(:client_ip, :timestamp, :status_code, :method, :path, :duration)
      }
    end
  end

  class BaseChannel
    def initialize(config, logger)
      @config = config
      @logger = logger
    end

    def enabled?
      @config[:enabled]
    end

    def supports_severity?(severity)
      allowed = @config[:severity] || ['critical', 'warning', 'info']
      allowed.include?(severity.to_s)
    end

    def send(alert)
      raise NotImplementedError, 'Subclasses must implement send method'
    end
  end

  class EmailChannel < BaseChannel
    def send(alert)
      require 'mail'
      
      smtp_config = @config[:smtp] || {}
      
      Mail.defaults do
        delivery_method :smtp, {
          address: smtp_config[:address],
          port: smtp_config[:port] || 587,
          domain: smtp_config[:domain],
          user_name: smtp_config[:user_name],
          password: smtp_config[:password],
          authentication: smtp_config[:authentication] || 'plain',
          enable_starttls_auto: smtp_config[:enable_starttls_auto] != false
        }
      end
      
      mail = Mail.new do
        from @config[:from]
        to @config[:to].join(', ')
        subject "[Rizhi Alert] [#{alert[:severity].upcase}] #{alert[:service]}"
        
        body build_email_body(alert)
      end
      
      mail.deliver!
    end

    private

    def build_email_body(alert)
      body = []
      
      body << "=" * 80
      body << "RIZHI ALERT NOTIFICATION"
      body << "=" * 80
      body << ""
      body << "Service: #{alert[:service]}"
      body << "Severity: #{alert[:severity].upcase}"
      body << "Type: #{alert[:type]}"
      body << "Time: #{alert[:timestamp]}"
      body << ""
      body << "Message:"
      body << alert[:message]
      body << ""
      
      if alert[:root_cause]
        body << "=" * 80
        body << "根因事件详情"
        body << "=" * 80
        body << ""
        body << "规则名称: #{alert[:rule_name]}"
        body << "显示名称: #{alert[:display_name]}"
        body << "聚合告警数: #{alert.dig(:details, :aggregated_alerts_count)}"
        body << ""
        
        if alert.dig(:details, :original_alerts)
          body << "原始告警列表:"
          body << "-" * 80
          alert[:details][:original_alerts].each_with_index do |orig, idx|
            body << ""
            body << "告警 #{idx + 1}:"
            body << "  类型: #{orig[:type]}"
            body << "  服务: #{orig[:service]}"
            body << "  消息: #{orig[:message]}"
          end
          body << ""
        end
      end
      
      if alert[:summary_update]
        body << "=" * 80
        body << "摘要更新详情"
        body << "=" * 80
        body << ""
        body << "累计次数: #{alert.dig(:details, :total_count)}"
        body << "接口: #{alert.dig(:details, :interface)}"
        body << "原始告警ID: #{alert.dig(:details, :original_alert_id)}"
        body << ""
      end
      
      if alert[:aggregated] && !alert[:root_cause] && !alert[:summary_update]
        body << "Aggregated Count: #{alert[:count]}"
        body << ""
        
        if alert[:details] && alert[:details][:unique_messages]
          body << "Unique Messages:"
          alert[:details][:unique_messages].each_with_index do |msg, idx|
            body << "  #{idx + 1}. #{msg}"
          end
          body << ""
        end
      end
      
      if alert[:context] && alert[:context][:snippets] && !alert[:context][:snippets].empty?
        body << "Context Snippets:"
        body << "-" * 80
        
        alert[:context][:snippets].each_with_index do |snippet, idx|
          body << ""
          body << "Snippet #{idx + 1}:"
          body << "  Source: #{snippet[:source]}"
          body << "  Raw: #{snippet[:raw_line]}" if snippet[:raw_line]
          
          if snippet[:parsed]
            parsed = snippet[:parsed]
            body << "  Parsed:"
            body << "    IP: #{parsed[:client_ip]}" if parsed[:client_ip]
            body << "    Time: #{parsed[:timestamp]}" if parsed[:timestamp]
            body << "    Status: #{parsed[:status_code]}" if parsed[:status_code]
            body << "    Method: #{parsed[:method]}" if parsed[:method]
            body << "    Path: #{parsed[:path]}" if parsed[:path]
            body << "    Duration: #{parsed[:duration]}ms" if parsed[:duration]
          end
        end
        
        body << "-" * 80
      end
      
      body << ""
      body << "=" * 80
      
      body.join("\n")
    end
  end

  class DingTalkChannel < BaseChannel
    def send(alert)
      require 'net/http'
      require 'uri'
      require 'json'
      require 'openssl'
      
      webhook = @config[:webhook]
      secret = @config[:secret]
      
      timestamp = (Time.now.to_f * 1000).to_i
      sign = generate_sign(timestamp, secret) if secret
      
      url = if secret
              "#{webhook}&timestamp=#{timestamp}&sign=#{URI.encode_www_form_component(sign)}"
            else
              webhook
            end
      
      uri = URI(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      
      request = Net::HTTP::Post.new(uri.path, 'Content-Type' => 'application/json')
      request.body = build_message(alert).to_json
      
      response = http.request(request)
      
      unless response.is_a?(Net::HTTPSuccess)
        raise "DingTalk API error: #{response.code} - #{response.body}"
      end
    end

    private

    def generate_sign(timestamp, secret)
      string_to_sign = "#{timestamp}\n#{secret}"
      hmac = OpenSSL::HMAC.digest('sha256', secret, string_to_sign)
      Base64.strict_encode64(hmac)
    end

    def build_message(alert)
      severity_emoji = {
        'critical' => '🔴',
        'high' => '🟠',
        'warning' => '🟡',
        'info' => '🟢'
      }
      
      emoji = severity_emoji[alert[:severity]] || '⚪'
      
      title = if alert[:root_cause]
                "#{emoji} [根因事件] Rizhi Alert - #{alert[:display_name]}"
              elsif alert[:summary_update]
                "#{emoji} [摘要更新] Rizhi Alert - #{alert[:service]}"
              else
                "#{emoji} Rizhi Alert - #{alert[:service]}"
              end
      
      content = []
      content << "**Service:** #{alert[:service]}"
      content << "**Severity:** #{alert[:severity].upcase}"
      content << "**Type:** #{alert[:type]}"
      content << "**Time:** #{alert[:timestamp]}"
      content << ""
      content << "**Message:**"
      content << alert[:message]
      
      if alert[:root_cause]
        content << ""
        content << "**根因事件详情:**"
        content << "- 规则名称: #{alert[:rule_name]}"
        content << "- 聚合告警数: #{alert.dig(:details, :aggregated_alerts_count)}"
        
        if alert.dig(:details, :original_alerts)
          content << ""
          content << "**原始告警:**"
          alert[:details][:original_alerts].first(5).each_with_index do |orig, idx|
            content << "#{idx + 1}. [#{orig[:type]}] #{orig[:service]}: #{orig[:message][0..50]}"
          end
        end
      end
      
      if alert[:summary_update]
        content << ""
        content << "**摘要更新详情:**"
        content << "- 累计次数: #{alert.dig(:details, :total_count)}"
        content << "- 接口: #{alert.dig(:details, :interface)}"
      end
      
      if alert[:aggregated] && !alert[:root_cause] && !alert[:summary_update]
        content << ""
        content << "**Aggregated Count:** #{alert[:count]}"
        
        if alert[:details] && alert[:details][:unique_messages]
          content << ""
          content << "**Unique Messages:**"
          alert[:details][:unique_messages].first(5).each_with_index do |msg, idx|
            content << "#{idx + 1}. #{msg}"
          end
        end
      end
      
      {
        msgtype: 'markdown',
        markdown: {
          title: title,
          text: content.join("\n")
        }
      }
    end
  end

  class WeWorkChannel < BaseChannel
    def send(alert)
      require 'net/http'
      require 'uri'
      require 'json'
      
      webhook = @config[:webhook]
      
      uri = URI(webhook)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      
      request = Net::HTTP::Post.new(uri.path, 'Content-Type' => 'application/json')
      request.body = build_message(alert).to_json
      
      response = http.request(request)
      
      unless response.is_a?(Net::HTTPSuccess)
        raise "WeWork API error: #{response.code} - #{response.body}"
      end
    end

    private

    def build_message(alert)
      severity_color = {
        'critical' => 'warning',
        'high' => 'comment',
        'warning' => 'info',
        'info' => 'normal'
      }
      
      color = severity_color[alert[:severity]] || 'normal'
      
      content = []
      
      if alert[:root_cause]
        content << "**[根因事件] Rizhi Alert Notification**"
      elsif alert[:summary_update]
        content << "**[摘要更新] Rizhi Alert Notification**"
      else
        content << "**Rizhi Alert Notification**"
      end
      
      content << ""
      content << "Service: #{alert[:service]}"
      content << "Severity: #{alert[:severity].upcase}"
      content << "Type: #{alert[:type]}"
      content << "Time: #{alert[:timestamp]}"
      content << ""
      content << "Message:"
      content << alert[:message]
      
      if alert[:root_cause]
        content << ""
        content << "根因事件详情:"
        content << "- 规则名称: #{alert[:rule_name]}"
        content << "- 显示名称: #{alert[:display_name]}"
        content << "- 聚合告警数: #{alert.dig(:details, :aggregated_alerts_count)}"
      end
      
      if alert[:summary_update]
        content << ""
        content << "摘要更新详情:"
        content << "- 累计次数: #{alert.dig(:details, :total_count)}"
        content << "- 接口: #{alert.dig(:details, :interface)}"
      end
      
      if alert[:aggregated] && !alert[:root_cause] && !alert[:summary_update]
        content << ""
        content << "Aggregated Count: #{alert[:count]}"
      end
      
      {
        msgtype: 'markdown',
        markdown: {
          content: content.join("\n")
        }
      }
    end
  end
end