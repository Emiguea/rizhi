require 'concurrent'

module Rizhi
  class MetricsStore
    def initialize(config, logger)
      @config = config
      @logger = logger
      @metrics = Concurrent::Hash.new
      @window_sizes = [1, 5, 15, 60, 300]
    end

    def record(log_entry)
      return unless log_entry[:parsed]
      
      service = log_entry[:service] || 'unknown'
      parsed = log_entry[:parsed]
      timestamp = Time.now.to_i
      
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

    def record_request(service, timestamp)
      ensure_service_metric(service, :request_count)
      @metrics[service][:request_count][timestamp] ||= 0
      @metrics[service][:request_count][timestamp] += 1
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
      
      ensure_service_metric(service, category)
      @metrics[service][category][timestamp] ||= 0
      @metrics[service][category][timestamp] += 1
      
      if status_code >= 400
        ensure_service_metric(service, :error_count)
        @metrics[service][:error_count][timestamp] ||= 0
        @metrics[service][:error_count][timestamp] += 1
      end
    end

    def record_duration(service, duration, timestamp)
      ensure_service_metric(service, :duration)
      @metrics[service][:duration][timestamp] = duration
      
      if duration > 1000
        ensure_service_metric(service, :slow_requests)
        @metrics[service][:slow_requests] ||= []
        @metrics[service][:slow_requests] << { duration: duration, timestamp: timestamp }
      end
    end

    def record_bytes(service, bytes, timestamp)
      ensure_service_metric(service, :bytes)
      @metrics[service][:bytes][timestamp] = bytes
    end

    def record_http_request(service, parsed, timestamp)
      if parsed[:path]
        ensure_service_metric(service, :paths)
        @metrics[service][:paths][timestamp] ||= {}
        @metrics[service][:paths][timestamp][parsed[:path]] ||= 0
        @metrics[service][:paths][timestamp][parsed[:path]] += 1
      end
      
      if parsed[:method]
        ensure_service_metric(service, :methods)
        @metrics[service][:methods][timestamp] ||= {}
        @metrics[service][:methods][timestamp][parsed[:method]] ||= 0
        @metrics[service][:methods][timestamp][parsed[:method]] += 1
      end
    end

    def ensure_service_metric(service, metric)
      @metrics[service] ||= Concurrent::Hash.new
      @metrics[service][metric] ||= Concurrent::Hash.new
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
