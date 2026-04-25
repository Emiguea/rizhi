require 'yaml'
require 'erb'

module Rizhi
  class Config
    DEFAULT_CONFIG = {
      global: {
        log_level: :info,
        log_file: nil,
        worker_threads: 4,
        queue_size: 10000
      },
      log_sources: {},
      parse_patterns: {},
      threshold_rules: {},
      anomaly_detection: {
        enabled: true,
        algorithms: {
          zscore: { enabled: true, window: 300, threshold: 3.0 },
          percentile: { enabled: true, window: 300, threshold: 99.0 },
          exponential_smoothing: { enabled: true, alpha: 0.3, threshold: 2.0 }
        }
      },
      attack_detection: {
        enabled: true,
        patterns: {}
      },
      alerting: {
        enabled: true,
        deduplication_window: 300,
        aggregation_window: 60,
        max_aggregated_alerts: 10,
        root_cause_detection: {
          enabled: true,
          window: 60,
          rules: [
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
          ]
        },
        alert_compression: {
          enabled: true,
          window: 300
        },
        channels: {}
      },
      persistence: {
        redis: { enabled: true, host: 'localhost', port: 6379, password: nil, db: 0, ttl: 86400 },
        influxdb: { enabled: true, host: 'localhost', port: 8086, username: 'admin', password: 'admin', database: 'rizhi', retention_policy: 'autogen', precision: 's' }
      },
      web: {
        enabled: true,
        host: '0.0.0.0',
        port: 4567,
        environment: :production,
        basic_auth: { enabled: false, username: 'admin', password: 'admin' }
      }
    }.freeze

    def initialize(config_file = nil)
      @config = DEFAULT_CONFIG.dup
      load_config(config_file) if config_file
    end

    def [](key)
      @config[key.to_sym]
    end

    def dig(*keys)
      @config.dig(*keys.map(&:to_sym))
    end

    def to_h
      @config.dup
    end

    private

    def load_config(config_file)
      return unless File.exist?(config_file)
      
      content = ERB.new(File.read(config_file)).result
      loaded_config = YAML.safe_load(content, permitted_classes: [Symbol, Time], aliases: true)
      
      deep_merge!(@config, loaded_config.transform_keys(&:to_sym))
    end

    def deep_merge!(hash, other_hash)
      other_hash.each_pair do |key, value|
        if hash.key?(key) && hash[key].is_a?(Hash) && value.is_a?(Hash)
          deep_merge!(hash[key], value)
        else
          hash[key] = value
        end
      end
    end
  end
end
