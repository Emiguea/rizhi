require 'concurrent'
require 'securerandom'

module Rizhi
  class AnomalyDetector
    MAX_HISTORY_SIZE = 10000
    
    def initialize(config, metrics_store, logger)
      @config = config
      @metrics_store = metrics_store
      @logger = logger
      @algorithms = load_algorithms
      @history = Concurrent::Map.new
      @locks = Concurrent::Map.new
    end

    def check(log_entry)
      return [] unless log_entry[:parsed]
      
      alerts = []
      service = log_entry[:service]
      parsed = log_entry[:parsed]
      
      metrics = extract_relevant_metrics(parsed, log_entry)
      
      metrics.each do |metric_name, value|
        next unless value.is_a?(Numeric)
        
        key = "#{service}:#{metric_name}"
        
        lock = get_lock(key)
        
        lock.synchronize do
          history = get_history(key)
          history << value
          
          @algorithms.each do |algo_name, algo_config|
            next unless algo_config[:enabled]
            
            if anomaly = detect_anomaly(algo_name, algo_config, history, value)
              alert = create_alert(algo_name, anomaly, metric_name, value, log_entry)
              alerts << alert if alert
            end
          end
          
          trim_history(key, history)
        end
      end
      
      alerts
    end

    private

    def load_algorithms
      anomaly_config = @config[:anomaly_detection] || {}
      algorithms = anomaly_config[:algorithms] || {}
      
      {
        zscore: {
          enabled: algorithms.dig(:zscore, :enabled) != false,
          window: algorithms.dig(:zscore, :window) || 300,
          threshold: algorithms.dig(:zscore, :threshold) || 3.0
        },
        percentile: {
          enabled: algorithms.dig(:percentile, :enabled) != false,
          window: algorithms.dig(:percentile, :window) || 300,
          threshold: algorithms.dig(:percentile, :threshold) || 99.0
        },
        exponential_smoothing: {
          enabled: algorithms.dig(:exponential_smoothing, :enabled) != false,
          alpha: algorithms.dig(:exponential_smoothing, :alpha) || 0.3,
          threshold: algorithms.dig(:exponential_smoothing, :threshold) || 2.0
        }
      }
    end

    def extract_relevant_metrics(parsed, log_entry)
      metrics = {}
      
      metrics[:status_code] = parsed[:status_code] if parsed[:status_code]
      metrics[:duration] = parsed[:duration] if parsed[:duration]
      metrics[:bytes] = parsed[:bytes] if parsed[:bytes]
      
      if log_entry[:type] == 'nginx' || log_entry[:type] == 'rails'
        metrics[:request_count] = 1
      end
      
      if parsed[:status_code] && parsed[:status_code] >= 400
        metrics[:error_count] = 1
      else
        metrics[:error_count] = 0
      end
      
      metrics
    end

    def get_lock(key)
      @locks.compute(key) do |old_lock|
        old_lock || Mutex.new
      end
    end

    def get_history(key)
      @history[key] ||= []
    end

    def trim_history(key, history)
      if history.size > MAX_HISTORY_SIZE
        history.replace(history.last(MAX_HISTORY_SIZE))
      end
    end

    def detect_anomaly(algo_name, algo_config, history, value)
      return nil if history.size < 10
      
      case algo_name
      when :zscore
        detect_zscore(algo_config, history, value)
      when :percentile
        detect_percentile(algo_config, history, value)
      when :exponential_smoothing
        detect_exponential_smoothing(algo_config, history, value)
      else
        nil
      end
    end

    def detect_zscore(config, history, value)
      window = config[:window]
      threshold = config[:threshold]
      
      recent = history.last(window)
      mean = recent.sum.to_f / recent.size
      variance = recent.sum { |x| (x - mean)**2 } / recent.size
      std_dev = Math.sqrt(variance)
      
      return nil if std_dev == 0
      
      z_score = (value - mean) / std_dev
      
      if z_score.abs > threshold
        {
          algorithm: 'zscore',
          z_score: z_score,
          mean: mean,
          std_dev: std_dev,
          threshold: threshold
        }
      end
    end

    def detect_percentile(config, history, value)
      window = config[:window]
      percentile_threshold = config[:threshold]
      
      recent = history.last(window).sort
      
      percentile_index = (percentile_threshold / 100.0 * recent.size).to_i
      percentile_value = recent[percentile_index]
      
      if value > percentile_value
        {
          algorithm: 'percentile',
          percentile_value: percentile_value,
          percentile_threshold: percentile_threshold
        }
      end
    end

    def detect_exponential_smoothing(config, history, value)
      alpha = config[:alpha]
      threshold = config[:threshold]
      
      recent = history.last(100)
      
      return nil if recent.size < 2
      
      smoothed = recent[0]
      residuals = []
      
      recent[1..-2].each do |v|
        residual = v - smoothed
        residuals << residual
        smoothed = alpha * v + (1 - alpha) * smoothed
      end
      
      predicted = alpha * recent[-2] + (1 - alpha) * smoothed
      residual = value - predicted
      
      mean_residual = residuals.sum.to_f / residuals.size
      std_residual = Math.sqrt(residuals.sum { |r| (r - mean_residual)**2 } / residuals.size)
      
      return nil if std_residual == 0
      
      z_score = (residual - mean_residual) / std_residual
      
      if z_score.abs > threshold
        {
          algorithm: 'exponential_smoothing',
          predicted: predicted,
          actual: value,
          residual: residual,
          z_score: z_score,
          threshold: threshold
        }
      end
    end

    def create_alert(algo_name, anomaly, metric_name, value, log_entry)
      {
        id: SecureRandom.uuid,
        type: 'anomaly',
        algorithm: algo_name.to_s,
        metric: metric_name,
        service: log_entry[:service],
        severity: 'warning',
        message: "Anomaly detected in #{metric_name}: #{value} (algorithm: #{algo_name})",
        value: value,
        anomaly_details: anomaly,
        timestamp: Time.now,
        context: {
          log_entry: log_entry
        }
      }
    end
  end
end
