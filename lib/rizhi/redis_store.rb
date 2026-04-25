require 'redis'
require 'json'

module Rizhi
  class RedisStore
    def initialize(config, logger)
      @config = config
      @logger = logger
      @redis_config = @config[:redis] || {}
      @ttl = @redis_config[:ttl] || 86400
      @enabled = @redis_config[:enabled] != false
      @client = nil
    end

    def connect
      return unless @enabled
      
      begin
        @client = Redis.new(
          host: @redis_config[:host] || 'localhost',
          port: @redis_config[:port] || 6379,
          password: @redis_config[:password],
          db: @redis_config[:db] || 0
        )
        
        @client.ping
        @logger.info('Connected to Redis successfully')
      rescue => e
        @logger.error("Failed to connect to Redis: #{e.message}")
        @client = nil
      end
    end

    def disconnect
      if @client
        @client.close
        @client = nil
      end
    end

    def record_counter(key, value = 1)
      return unless @client
      
      full_key = "rizhi:counter:#{key}"
      @client.incrby(full_key, value)
      @client.expire(full_key, @ttl)
    end

    def get_counter(key)
      return 0 unless @client
      
      full_key = "rizhi:counter:#{key}"
      @client.get(full_key).to_i
    end

    def record_metric(service, metric, value, timestamp = Time.now.to_i)
      return unless @client
      
      key = "rizhi:metric:#{service}:#{metric}"
      
      @client.zadd(key, timestamp, "#{timestamp}:#{value}")
      @client.expire(key, @ttl)
      
      key_1m = "rizhi:metric:#{service}:#{metric}:1m"
      @client.lpush(key_1m, value)
      @client.ltrim(key_1m, 0, 59)
      @client.expire(key_1m, @ttl)
      
      key_5m = "rizhi:metric:#{service}:#{metric}:5m"
      @client.lpush(key_5m, value)
      @client.ltrim(key_5m, 0, 299)
      @client.expire(key_5m, @ttl)
    end

    def get_metrics(service, metric, window_seconds = 60)
      return [] unless @client
      
      key = "rizhi:metric:#{service}:#{metric}"
      now = Time.now.to_i
      cutoff = now - window_seconds
      
      items = @client.zrangebyscore(key, cutoff, '+inf')
      
      items.map do |item|
        ts, val = item.split(':', 2)
        { timestamp: ts.to_i, value: val.to_f }
      end
    end

    def aggregate_metrics(service, metric, window_seconds = 60)
      metrics = get_metrics(service, metric, window_seconds)
      return nil if metrics.empty?
      
      values = metrics.map { |m| m[:value] }
      
      {
        count: values.size,
        sum: values.sum,
        avg: values.sum.to_f / values.size,
        min: values.min,
        max: values.max,
        p50: percentile(values, 50),
        p95: percentile(values, 95),
        p99: percentile(values, 99)
      }
    end

    def record_alerts(alerts)
      return unless @client && alerts && !alerts.empty?
      
      alerts.each do |alert|
        key = "rizhi:alert:#{alert[:id]}"
        @client.setex(key, @ttl, alert.to_json)
        
        service_key = "rizhi:alerts:#{alert[:service]}"
        @client.lpush(service_key, alert[:id])
        @client.ltrim(service_key, 0, 999)
        @client.expire(service_key, @ttl)
        
        severity_key = "rizhi:alerts:severity:#{alert[:severity]}"
        @client.lpush(severity_key, alert[:id])
        @client.ltrim(severity_key, 0, 999)
        @client.expire(severity_key, @ttl)
      end
    end

    def get_recent_alerts(service = nil, limit = 100)
      return [] unless @client
      
      key = if service
              "rizhi:alerts:#{service}"
            else
              "rizhi:alerts:all"
            end
      
      alert_ids = @client.lrange(key, 0, limit - 1)
      return [] if alert_ids.empty?
      
      alerts = []
      alert_ids.each do |id|
        alert_json = @client.get("rizhi:alert:#{id}")
        if alert_json
          alerts << JSON.parse(alert_json, symbolize_names: true)
        end
      end
      
      alerts
    end

    def record_log_entry(log_entry)
      return unless @client
      
      key = "rizhi:log:#{log_entry[:service]}:#{Time.now.to_i}"
      
      entry_to_store = {
        source: log_entry[:source],
        type: log_entry[:type],
        service: log_entry[:service],
        tags: log_entry[:tags],
        raw_line: log_entry[:raw_line],
        parsed: log_entry[:parsed],
        collected_at: log_entry[:collected_at],
        parsed_at: log_entry[:parsed_at]
      }
      
      @client.lpush(key, entry_to_store.to_json)
      @client.ltrim(key, 0, 999)
      @client.expire(key, @ttl)
    end

    private

    def percentile(values, percentile)
      return nil if values.empty?
      
      sorted = values.sort
      index = (percentile.to_f / 100.0 * (sorted.size - 1)).round
      sorted[index]
    end
  end
end
