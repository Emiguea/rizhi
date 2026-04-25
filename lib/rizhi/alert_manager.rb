require 'concurrent'
require 'securerandom'
require 'json'

module Rizhi
  class AlertManager
    CLEANUP_INTERVAL = 60
    
    def initialize(config, logger)
      @config = config
      @logger = logger
      @alerting_config = @config[:alerting] || {}
      
      @deduplication_window = @alerting_config[:deduplication_window] || 300
      @aggregation_window = @alerting_config[:aggregation_window] || 60
      @max_aggregated_alerts = @alerting_config[:max_aggregated_alerts] || 10
      
      @recent_alerts = Concurrent::Map.new
      @pending_aggregations = Concurrent::Map.new
      
      @last_cleanup = Concurrent::AtomicFixnum.new(Time.now.to_i)
      @lock = Mutex.new
      
      @channels = initialize_channels
    end

    def process(alerts)
      return if alerts.empty?
      
      alerts.each do |alert|
        next unless valid_alert?(alert)
        
        deduplicated = deduplicate(alert)
        next if deduplicated
        
        aggregate(alert)
      end
      
      send_pending_aggregations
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

    def deduplicate(alert)
      key = deduplication_key(alert)
      now = Time.now.to_i
      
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
      
      if alert[:aggregated]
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
      title = "#{emoji} Rizhi Alert - #{alert[:service]}"
      
      content = []
      content << "**Service:** #{alert[:service]}"
      content << "**Severity:** #{alert[:severity].upcase}"
      content << "**Type:** #{alert[:type]}"
      content << "**Time:** #{alert[:timestamp]}"
      content << ""
      content << "**Message:**"
      content << alert[:message]
      
      if alert[:aggregated]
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
      content << "**Rizhi Alert Notification**"
      content << ""
      content << "Service: #{alert[:service]}"
      content << "Severity: #{alert[:severity].upcase}"
      content << "Type: #{alert[:type]}"
      content << "Time: #{alert[:timestamp]}"
      content << ""
      content << "Message:"
      content << alert[:message]
      
      if alert[:aggregated]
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
