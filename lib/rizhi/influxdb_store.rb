require 'influxdb'
require 'json'

module Rizhi
  class InfluxDBStore
    def initialize(config, logger)
      @config = config
      @logger = logger
      @influxdb_config = @config[:influxdb] || {}
      @enabled = @influxdb_config[:enabled] != false
      @client = nil
    end

    def connect
      return unless @enabled
      
      begin
        @client = InfluxDB::Client.new(
          @influxdb_config[:database] || 'rizhi',
          host: @influxdb_config[:host] || 'localhost',
          port: @influxdb_config[:port] || 8086,
          username: @influxdb_config[:username] || 'admin',
          password: @influxdb_config[:password] || 'admin',
          time_precision: @influxdb_config[:precision] || 's'
        )
        
        @client.list_databases
        @logger.info('Connected to InfluxDB successfully')
        
        create_database_if_not_exists
      rescue => e
        @logger.error("Failed to connect to InfluxDB: #{e.message}")
        @client = nil
      end
    end

    def disconnect
      @client = nil
    end

    def write_point(series, values, tags = {}, timestamp = nil)
      return unless @client
      
      data = {
        values: values,
        tags: tags || {}
      }
      
      data[:timestamp] = timestamp if timestamp
      
      @client.write_point(series, data)
    end

    def record_log_metrics(log_entry)
      return unless @client && log_entry[:parsed]
      
      service = log_entry[:service] || 'unknown'
      type = log_entry[:type] || 'unknown'
      parsed = log_entry[:parsed]
      
      tags = {
        service: service,
        type: type,
        source: log_entry[:source] || 'unknown'
      }
      
      values = {}
      
      values[:count] = 1
      
      if parsed[:status_code]
        values[:status_code] = parsed[:status_code]
        tags[:status_category] = status_category(parsed[:status_code])
      end
      
      if parsed[:duration]
        values[:duration_ms] = parsed[:duration]
      end
      
      if parsed[:bytes]
        values[:bytes] = parsed[:bytes]
      end
      
      if parsed[:method]
        tags[:method] = parsed[:method]
      end
      
      if parsed[:path]
        tags[:path] = parsed[:path].split('?')[0]
      end
      
      write_point('logs', values, tags)
      
      if parsed[:status_code] && parsed[:status_code] >= 400
        error_tags = tags.merge(
          status_code: parsed[:status_code].to_s
        )
        
        write_point('errors', { count: 1 }, error_tags)
      end
      
      if parsed[:duration] && parsed[:duration] > 1000
        slow_tags = tags.merge(
          duration_threshold: '1s'
        )
        
        write_point('slow_requests', { duration_ms: parsed[:duration] }, slow_tags)
      end
    end

    def record_alert(alert)
      return unless @client
      
      tags = {
        service: alert[:service] || 'unknown',
        severity: alert[:severity] || 'unknown',
        type: alert[:type] || 'unknown'
      }
      
      if alert[:rule_name]
        tags[:rule_name] = alert[:rule_name]
      end
      
      if alert[:attack_type]
        tags[:attack_type] = alert[:attack_type]
      end
      
      values = {
        count: 1,
        message: alert[:message]
      }
      
      if alert[:value]
        values[:value] = alert[:value].to_f
      end
      
      if alert[:aggregated]
        values[:aggregated_count] = alert[:count]
      end
      
      write_point('alerts', values, tags)
    end

    def query(query_string)
      return [] unless @client
      
      begin
        @client.query(query_string)
      rescue => e
        @logger.error("InfluxDB query error: #{e.message}")
        []
      end
    end

    def get_qps_trend(service, minutes = 60)
      query = <<-QUERY
        SELECT sum("count") as total
        FROM "logs"
        WHERE "service" = '#{service}' AND time > now() - #{minutes}m
        GROUP BY time(1m) fill(0)
      QUERY
      
      result = query(query)
      
      return [] if result.empty?
      
      result.first['values'].map do |point|
        {
          time: point['time'],
          qps: point['total'] ? point['total'] / 60.0 : 0
        }
      end
    end

    def get_error_rate(service, minutes = 60)
      query = <<-QUERY
        SELECT 
          sum("count") as total,
          sum(if("status_code" >= 400, "count", 0)) as errors
        FROM "logs"
        WHERE "service" = '#{service}' AND time > now() - #{minutes}m
        GROUP BY time(1m) fill(0)
      QUERY
      
      result = query(query)
      
      return [] if result.empty?
      
      result.first['values'].map do |point|
        total = point['total'] || 0
        errors = point['errors'] || 0
        rate = total > 0 ? (errors.to_f / total * 100) : 0
        
        {
          time: point['time'],
          error_rate: rate,
          total: total,
          errors: errors
        }
      end
    end

    def get_top_slow_endpoints(service, limit = 10, minutes = 60)
      query = <<-QUERY
        SELECT mean("duration_ms") as avg_duration, count(*) as count
        FROM "slow_requests"
        WHERE "service" = '#{service}' AND time > now() - #{minutes}m
        GROUP BY "path"
        ORDER BY avg_duration DESC
        LIMIT #{limit}
      QUERY
      
      result = query(query)
      
      return [] if result.empty?
      
      endpoints = []
      
      result.each do |group|
        tags = group['tags'] || {}
        values = group['values']&.first || {}
        
        endpoints << {
          path: tags['path'],
          avg_duration_ms: values['avg_duration'],
          count: values['count']
        }
      end
      
      endpoints.sort_by { |e| -e[:avg_duration_ms] }
    end

    private

    def create_database_if_not_exists
      return unless @client
      
      database = @influxdb_config[:database] || 'rizhi'
      
      databases = @client.list_databases
      unless databases.any? { |db| db['name'] == database }
        @client.create_database(database)
        @logger.info("Created InfluxDB database: #{database}")
      end
    end

    def status_category(code)
      case code
      when 200..299 then '2xx'
      when 300..399 then '3xx'
      when 400..499 then '4xx'
      when 500..599 then '5xx'
      else 'other'
      end
    end
  end
end
