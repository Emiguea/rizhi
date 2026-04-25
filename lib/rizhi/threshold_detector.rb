require 'concurrent'

module Rizhi
  class ThresholdDetector
    def initialize(config, metrics_store, logger)
      @config = config
      @metrics_store = metrics_store
      @logger = logger
      @rules = load_rules
    end

    def check(log_entry)
      return [] unless log_entry[:parsed]
      
      alerts = []
      service = log_entry[:service]
      parsed = log_entry[:parsed]
      
      @rules.each do |rule|
        next unless rule[:enabled]
        next unless rule[:service] == 'all' || rule[:service] == service
        
        metric_value = extract_metric(rule[:metric], parsed, log_entry)
        next unless metric_value
        
        window = rule[:window] || 60
        aggregated_value = @metrics_store.aggregate(rule[:metric], service, window)
        
        if aggregated_value && check_threshold(aggregated_value, rule)
          alert = create_alert(rule, aggregated_value, log_entry)
          alerts << alert if alert
        end
      end
      
      alerts
    end

    private

    def load_rules
      rules = []
      threshold_rules = @config[:threshold_rules] || {}
      
      threshold_rules.each do |name, rule_config|
        rules << {
          name: name.to_s,
          enabled: rule_config[:enabled] != false,
          service: rule_config[:service] || 'all',
          metric: rule_config[:metric],
          threshold: rule_config[:threshold],
          window: rule_config[:window] || 60,
          severity: rule_config[:severity] || 'warning',
          message: rule_config[:message] || "Threshold exceeded for #{name}"
        }
      end
      
      rules
    end

    def extract_metric(metric_name, parsed, log_entry)
      case metric_name.to_sym
      when :error_rate
        parsed[:status_code] && parsed[:status_code] >= 400 ? 1 : 0
      when :error_count
        parsed[:status_code] && parsed[:status_code] >= 400 ? 1 : 0
      when :qps
        1
      when :avg_response_time, :response_time
        parsed[:duration]
      when :query_duration
        parsed[:duration] if log_entry[:type] == 'postgresql' || log_entry[:type] == 'mysql'
      else
        parsed[metric_name.to_sym]
      end
    end

    def check_threshold(value, rule)
      threshold = rule[:threshold]
      
      case rule[:metric].to_sym
      when :error_rate
        value > threshold
      when :qps, :error_count, :avg_response_time, :response_time, :query_duration
        value > threshold
      else
        value > threshold
      end
    end

    def create_alert(rule, value, log_entry)
      message = rule[:message].gsub('{{value}}', value.to_s)
      
      {
        id: generate_alert_id,
        type: 'threshold',
        rule_name: rule[:name],
        service: log_entry[:service],
        severity: rule[:severity],
        message: message,
        value: value,
        threshold: rule[:threshold],
        metric: rule[:metric],
        timestamp: Time.now,
        context: {
          log_entry: log_entry,
          window: rule[:window]
        }
      }
    end

    def generate_alert_id
      SecureRandom.uuid
    end
  end
end
