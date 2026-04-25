require 'concurrent'

module Rizhi
  class MetricsStore
    MAX_AGE_SECONDS = 3600
    CLEANUP_INTERVAL = 60
    
    def initialize(config, logger)
      @config = config
      @logger = logger
      @metrics = Concurrent::Map.new
      @window_sizes = [1, 5, 15, 60, 300]
      @last_cleanup = Concurrent::AtomicFixnum.new(Time.now.to_i)
      @lock = Mutex.new
    end

    def record(log_entry)
      return unless log_entry[:parsed]
      
      service = log_entry[:service] || 'unknown'
      parsed = log_entry[:parsed]
      timestamp = Time.now.to_i
      
      maybe_cleanup(timestamp)
      
      record_request(service, timestamp)
      
      if parsed[:status_code]
        record_status_code(service, parsed[:status_code], timestamp)
      end
      
      if parsed[:duration]
        record_duration(service, parsed[:duration], timestamp)
      end
      
      if parsed[:bytes]
        record_bytes(service, parsed[:bytes], timestamp)
      end
      
      if log_entry[:type] == 'nginx' || log_entry[:type] == 'rails'
        record_http_request(service, parsed, timestamp)
      end
    end

    def aggregate(metric, service, window_seconds = 60)
      service_metrics = @metrics[service]
      return nil unless service_metrics
      
      metric_data = service_metrics[metric.to_sym]
      return nil unless metric_data
      
      now = Time.now.to_i
      cutoff = now - window_seconds
      
      values = metric_data.select { |ts, _| ts >= cutoff }.values
      
      return nil if values.empty?
      
      case metric.to_sym
      when :request_count, :error_count
        values.sum
      when :avg_duration, :avg_response_time
        values.sum.to_f / values.size
      when :max_duration
        values.max
      when :min_duration
        values.min
      when :p95_duration
        percentile(values, 95)
      when :p99_duration
        percentile(values, 99)
      when :error_rate
        total = service_metrics[:request_count]&.select { |ts, _| ts >= cutoff }&.values&.sum || 0
        errors = values.sum
        total > 0 ? (errors.to_f / total * 100) : 0
      else
        values.sum
      end
    end

    def get_metrics(service, window_seconds = 60)
      now = Time.now.to_i
      cutoff = now - window_seconds
      
      service_metrics = @metrics[service]
      return {} unless service_metrics
      
      result = {}
      
      service_metrics.each do |metric, data|
        values = data.select { |ts, _| ts >= cutoff }.values
        
        next if values.empty?
        
        case metric
        when :request_count
          result[:request_count] = values.sum
          result[:qps] = values.sum.to_f / window_seconds
        when :error_count
          result[:error_count] = values.sum
        when :duration
          result[:avg_duration] = values.sum.to_f / values.size
          result[:max_duration] = values.max
          result[:min_duration] = values.min
          result[:p95_duration] = percentile(values, 95)
          result[:p99_duration] = percentile(values, 99)
        when :bytes
          result[:total_bytes] = values.sum
          result[:avg_bytes] = values.sum.to_f / values.size
        when :status_2xx
          result[:status_2xx] = values.sum
        when :status_3xx
          result[:status_3xx] = values.sum
        when :status_4xx
          result[:status_4xx] = values.sum
        when :status_5xx
          result[:status_5xx] = values.sum
        when :paths
          result[:top_paths] = top_n(values, 10)
        when :methods
          result[:methods] = count_by_key(values)
        end
      end
      
      if result[:request_count] && result[:error_count]
        result[:error_rate] = result[:error_count].to_f / result[:request_count] * 100
      end
      
      result
    end

    def get_all_services
      @metrics.keys
    end

    def get_top_slow_requests(service, limit = 10)
      service_metrics = @metrics[service]
      return [] unless service_metrics && service_metrics[:slow_requests]
      
      service_metrics[:slow_requests].last(limit).reverse
    end

    private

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
      @logger.debug('Cleaning up expired metrics entries...')
      
      cutoff = now - MAX_AGE_SECONDS
      
      @metrics.each_pair do |service, service_metrics|
        next unless service_metrics
        
        service_metrics.each_pair do |metric, data|
          next unless data.is_a?(Concurrent::Map)
          
          expired_keys = []
          
          data.each_pair do |key, _|
            if key.is_a?(Integer) && key < cutoff
              expired_keys << key
            end
          end
          
          expired_keys.each { |key| data.delete(key) }
        end
        
        if service_metrics[:slow_requests] && service_metrics[:slow_requests].is_a?(Array)
          service_metrics[:slow_requests].keep_if { |req| req[:timestamp] >= cutoff }
        end
      end
    end

    def record_request(service, timestamp)
      increment_counter(service, :request_count, timestamp)
    end

    def record_status_code(service, status_code, timestamp)
      category = case status_code
                 when 200..299 then :status_2xx
                 when 300..399 then :status_3xx
                 when 400..499 then :status_4xx
                 when 500..599 then :status_5xx
                 else
                   :status_other
                 end
      
      increment_counter(service, category, timestamp)
      
      if status_code >= 400
        increment_counter(service, :error_count, timestamp)
      end
    end

    def record_duration(service, duration, timestamp)
      @metrics.compute(service) do |old_service_metrics|
        service_metrics = old_service_metrics || Concurrent::Map.new
        
        service_metrics.compute(:duration) do |old_duration_map|
          duration_map = old_duration_map || Concurrent::Map.new
          duration_map[timestamp] = duration
          duration_map
        end
        
        if duration > 1000
          service_metrics.compute(:slow_requests) do |old_slow_requests|
            slow_requests = old_slow_requests || []
            slow_requests << { duration: duration, timestamp: timestamp }
            slow_requests.last(1000)
          end
        end
        
        service_metrics
      end
    end

    def record_bytes(service, bytes, timestamp)
      @metrics.compute(service) do |old_service_metrics|
        service_metrics = old_service_metrics || Concurrent::Map.new
        
        service_metrics.compute(:bytes) do |old_bytes_map|
          bytes_map = old_bytes_map || Concurrent::Map.new
          bytes_map[timestamp] = bytes
          bytes_map
        end
        
        service_metrics
      end
    end

    def record_http_request(service, parsed, timestamp)
      if parsed[:path]
        record_path_count(service, parsed[:path], timestamp)
      end
      
      if parsed[:method]
        record_method_count(service, parsed[:method], timestamp)
      end
    end

    def increment_counter(service, metric, timestamp)
      @metrics.compute(service) do |old_service_metrics|
        service_metrics = old_service_metrics || Concurrent::Map.new
        
        service_metrics.compute(metric) do |old_counter_map|
          counter_map = old_counter_map || Concurrent::Map.new
          
          counter_map.compute(timestamp) do |old_value|
            (old_value || 0) + 1
          end
          
          counter_map
        end
        
        service_metrics
      end
    end

    def record_path_count(service, path, timestamp)
      @metrics.compute(service) do |old_service_metrics|
        service_metrics = old_service_metrics || Concurrent::Map.new
        
        service_metrics.compute(:paths) do |old_paths_map|
          paths_map = old_paths_map || Concurrent::Map.new
          
          paths_map.compute(timestamp) do |old_ts_map|
            ts_map = old_ts_map || Concurrent::Map.new
            
            ts_map.compute(path) do |old_count|
              (old_count || 0) + 1
            end
            
            ts_map
          end
          
          paths_map
        end
        
        service_metrics
      end
    end

    def record_method_count(service, method, timestamp)
      @metrics.compute(service) do |old_service_metrics|
        service_metrics = old_service_metrics || Concurrent::Map.new
        
        service_metrics.compute(:methods) do |old_methods_map|
          methods_map = old_methods_map || Concurrent::Map.new
          
          methods_map.compute(timestamp) do |old_ts_map|
            ts_map = old_ts_map || Concurrent::Map.new
            
            ts_map.compute(method) do |old_count|
              (old_count || 0) + 1
            end
            
            ts_map
          end
          
          methods_map
        end
        
        service_metrics
      end
    end

    def percentile(values, percentile)
      return nil if values.empty?
      
      sorted = values.sort
      index = (percentile.to_f / 100.0 * (sorted.size - 1)).round
      sorted[index]
    end

    def top_n(hash_by_time, n)
      aggregated = Hash.new(0)
      
      hash_by_time.each_value do |path_counts|
        path_counts.each do |path, count|
          aggregated[path] += count
        end
      end
      
      aggregated.sort_by { |_, count| -count }.first(n).to_h
    end

    def count_by_key(hash_by_time)
      aggregated = Hash.new(0)
      
      hash_by_time.each_value do |key_counts|
        key_counts.each do |key, count|
          aggregated[key] += count
        end
      end
      
      aggregated
    end
  end
end
