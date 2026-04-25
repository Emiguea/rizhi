require 'json'
require 'time'

module Rizhi
  class LogParser
    GROK_PATTERNS = {
      'USER' => '[a-zA-Z0-9_-]+',
      'USERNAME' => '[a-zA-Z0-9_-]+',
      'INT' => '[+-]?[0-9]+',
      'NUMBER' => '[+-]?[0-9]+(?:\.[0-9]+)?',
      'BASE10NUM' => '[+-]?[0-9]+(?:\.[0-9]+)?',
      'WORD' => '\b\w+\b',
      'NOTSPACE' => '\S+',
      'SPACE' => '\s*',
      'DATA' => '.*?',
      'GREEDYDATA' => '.*',
      'QUOTEDSTRING' => '(?>(?<!\\)(?>\\\\)*"[^"\\\\]*(?:\\\\.[^"\\\\]*)*"|(?<!\\)(?>\\\\)*\'[^\'\\\\]*(?:\\\\.[^\'\\\\]*)*\')',
      'UUID' => '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}',
      'MAC' => '(?i)(?:[0-9A-F]{2}[:-]){5}(?:[0-9A-F]{2})',
      'IP' => '(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)',
      'IPORHOST' => '(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|(?i)\b(?:[a-z0-9]+(?:-*[a-z0-9]+)*\.)*[a-z]{2,}\b',
      'HOST' => '\b(?:[a-z0-9]+(?:-*[a-z0-9]+)*\.)*[a-z]{2,}\b',
      'HOSTNAME' => '\b(?:[a-z0-9]+(?:-*[a-z0-9]+)*\.)*[a-z]{2,}\b',
      'PATH' => '(?:/[a-zA-Z0-9_.-]+)+/*',
      'URIPATH' => '(?:/[a-zA-Z0-9_.-]+)+/*',
      'URIPARAM' => '\?[a-zA-Z0-9_&=]*',
      'URIPATHPARAM' => '%{URIPATH:path}(?:%{URIPARAM:params})?',
      'URI' => '%{URIPROTO:proto}://(?:%{USER:user}(?::%{WORD:pass})?@)?%{HOSTNAME:host}(?::%{INT:port})?%{URIPATHPARAM}',
      'URIPROTO' => '[A-Za-z]+(?:\\+[A-Za-z]+)*',
      'HTTPDATE' => '%{INT:day}/%{MONTH:month}/%{INT:year}:%{INT:hour}:%{INT:min}:%{INT:sec} %{INT:tz_hour}%{INT:tz_min}',
      'MONTH' => '(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)',
      'TIMESTAMP_ISO8601' => '%{YEAR:year}-%{MONTHNUM:month}-%{MONTHDAY:day}[T ]%{HOUR:hour}:%{MINUTE:min}:%{SECOND:sec}(?:%{ISO8601_TIMEZONE:tz})?',
      'YEAR' => '[0-9]{4}',
      'MONTHNUM' => '[0-9]{1,2}',
      'MONTHDAY' => '(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])',
      'HOUR' => '(?:2[0123]|[01]?[0-9])',
      'MINUTE' => '(?:[0-5][0-9])',
      'SECOND' => '(?:[0-5]?[0-9])(?:\.[0-9]+)?',
      'ISO8601_TIMEZONE' => '(?:Z|[+-]%{HOUR}:%{MINUTE})',
      'TZ_OFFSET' => '[+-][0-9]{4}'
    }.freeze

    LOG_TYPE_PATTERNS = {
      nginx: {
        combined: '^%{IPORHOST:client_ip} - %{USER:ident} \[%{HTTPDATE:timestamp}\] "%{WORD:method} %{URIPATHPARAM:request} HTTP/%{NUMBER:http_version}" %{NUMBER:status_code} %{NUMBER:body_bytes_sent} "%{URI:referrer}" "%{DATA:user_agent}"$',
        main: '^%{IPORHOST:client_ip} - %{USER:ident} \[%{HTTPDATE:timestamp}\] "%{WORD:method} %{URIPATHPARAM:request} HTTP/%{NUMBER:http_version}" %{NUMBER:status_code} %{NUMBER:body_bytes_sent} "%{URI:referrer}" "%{DATA:user_agent}" %{NUMBER:request_time}$'
      },
      rails: {
        default: [
          '^Started %{WORD:method} "%{URIPATH:path}" for %{IPORHOST:client_ip} at %{TIMESTAMP_ISO8601:timestamp}$',
          '^Processing by %{DATA:controller}#%{DATA:action} as %{WORD:format}$',
          '^Completed %{NUMBER:status_code} %{WORD:status_text} in %{NUMBER:duration}ms \(%{GREEDYDATA:details}\)$'
        ]
      },
      postgresql: {
        default: '^%{TIMESTAMP_ISO8601:timestamp} %{USER:user}@%{HOST:host} %{GREEDYDATA:database} \[%{NUMBER:pid}\]: %{DATA:log_level}:  %{GREEDYDATA:message}$'
      },
      mysql: {
        default: '^%{TIMESTAMP_ISO8601:timestamp} %{DATA:log_level} \[%{NUMBER:pid}\] %{GREEDYDATA:message}$'
      }
    }.freeze

    MONTH_MAP = {
      'Jan' => 1, 'Feb' => 2, 'Mar' => 3, 'Apr' => 4, 'May' => 5, 'Jun' => 6,
      'Jul' => 7, 'Aug' => 8, 'Sep' => 9, 'Oct' => 10, 'Nov' => 11, 'Dec' => 12
    }.freeze

    def initialize(config, logger)
      @config = config
      @logger = logger
      @custom_patterns = @config[:parse_patterns] || {}
      @compiled_patterns = {}
    end

    def parse(log_entry)
      type = log_entry[:type]
      raw_line = log_entry[:raw_line]
      
      return nil unless type && raw_line
      
      parsed = nil
      
      case type.to_sym
      when :nginx
        parsed = parse_nginx(raw_line)
      when :rails
        parsed = parse_rails(raw_line)
      when :postgresql, :mysql
        parsed = parse_database(raw_line, type)
      else
        parsed = parse_generic(raw_line, type)
      end
      
      if parsed
        parsed = normalize_fields(parsed)
        log_entry[:parsed] = parsed
        log_entry[:parsed_at] = Time.now.to_f
      end
      
      log_entry
    end

    private

    def parse_nginx(line)
      patterns = LOG_TYPE_PATTERNS[:nginx]
      
      patterns.each do |pattern_name, pattern_str|
        compiled = compile_grok_pattern(pattern_str)
        match = compiled.match(line)
        
        if match
          result = match.named_captures
          result[:log_format] = pattern_name.to_s
          return result
        end
      end
      
      nil
    end

    def parse_rails(line)
      result = {}
      
      if line.include?('Started ')
        pattern = LOG_TYPE_PATTERNS[:rails][:default][0]
        compiled = compile_grok_pattern(pattern)
        match = compiled.match(line)
        if match
          result.merge!(match.named_captures)
          result[:log_type] = 'start'
        end
      elsif line.include?('Processing by ')
        pattern = LOG_TYPE_PATTERNS[:rails][:default][1]
        compiled = compile_grok_pattern(pattern)
        match = compiled.match(line)
        if match
          result.merge!(match.named_captures)
          result[:log_type] = 'processing'
        end
      elsif line.include?('Completed ')
        pattern = LOG_TYPE_PATTERNS[:rails][:default][2]
        compiled = compile_grok_pattern(pattern)
        match = compiled.match(line)
        if match
          result.merge!(match.named_captures)
          result[:log_type] = 'completed'
        end
      end
      
      result.empty? ? nil : result
    end

    def parse_database(line, type)
      pattern = LOG_TYPE_PATTERNS[type.to_sym][:default]
      compiled = compile_grok_pattern(pattern)
      match = compiled.match(line)
      
      match ? match.named_captures : nil
    end

    def parse_generic(line, type)
      custom_patterns = @custom_patterns[type.to_s] || @custom_patterns[type.to_sym]
      
      if custom_patterns
        compiled = compile_grok_pattern(custom_patterns)
        match = compiled.match(line)
        return match.named_captures if match
      end
      
      nil
    end

    def compile_grok_pattern(pattern_str)
      return @compiled_patterns[pattern_str] if @compiled_patterns.key?(pattern_str)
      
      regex_str = pattern_str.dup
      
      regex_str.gsub!(/%\{([^:}]+)(?::([^}]+))?(?::([^}]+))?\}/) do
        pattern_name = $1
        field_name = $2
        modifier = $3
        
        pattern = GROK_PATTERNS[pattern_name] || @custom_patterns[pattern_name]
        
        if pattern
          if field_name
            "(?<#{field_name}>#{pattern})"
          else
            "(?:#{pattern})"
          end
        else
          $&
        end
      end
      
      @compiled_patterns[pattern_str] = Regexp.new(regex_str)
    end

    def normalize_fields(fields)
      normalized = {}
      
      fields.each do |key, value|
        key = key.to_s
        value = value.strip if value.is_a?(String)
        
        case key
        when 'status_code', 'code'
          normalized[:status_code] = value.to_i if value
        when 'duration', 'request_time', 'query_duration'
          normalized[:duration] = value.to_f if value
        when 'body_bytes_sent', 'bytes'
          normalized[:bytes] = value.to_i if value
        when 'timestamp', 'time'
          normalized[:timestamp] = parse_timestamp(value)
        when 'client_ip', 'ip', 'remote_addr'
          normalized[:client_ip] = value
        when 'method', 'http_method'
          normalized[:method] = value&.upcase
        when 'path', 'request', 'uri'
          normalized[:path] = value
        when 'user_agent', 'agent'
          normalized[:user_agent] = value
        when 'referrer', 'referer'
          normalized[:referrer] = value
        when 'controller', 'action', 'format'
          normalized[key.to_sym] = value
        when 'log_level', 'level'
          normalized[:log_level] = value&.downcase
        when 'message', 'msg'
          normalized[:message] = value
        else
          normalized[key.to_sym] = value
        end
      end
      
      normalized
    end

    def parse_timestamp(value)
      return nil unless value
      
      begin
        if value.match?(/^\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2}/)
          parse_nginx_timestamp(value)
        else
          Time.parse(value)
        end
      rescue ArgumentError
        nil
      end
    end

    def parse_nginx_timestamp(value)
      match = value.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]?\d{4})$/)
      
      return nil unless match
      
      day = match[1].to_i
      month = MONTH_MAP[match[2]]
      year = match[3].to_i
      hour = match[4].to_i
      min = match[5].to_i
      sec = match[6].to_i
      tz_offset = match[7]
      
      Time.new(year, month, day, hour, min, sec, tz_offset)
    end
  end
end
