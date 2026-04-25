require 'securerandom'

module Rizhi
  class AttackDetector
    def initialize(config, logger)
      @config = config
      @logger = logger
      @attack_patterns = load_patterns
    end

    def check(log_entry)
      return [] unless log_entry[:parsed]
      
      alerts = []
      parsed = log_entry[:parsed]
      
      text_to_check = extract_text_for_checking(parsed, log_entry)
      
      @attack_patterns.each do |attack_type, patterns|
        patterns.each do |pattern|
          if text_to_check.any? { |text| Regexp.new(pattern).match?(text) }
            alert = create_alert(attack_type, pattern, log_entry)
            alerts << alert
            break
          end
        end
      end
      
      alerts
    end

    private

    def load_patterns
      attack_config = @config[:attack_detection] || {}
      patterns = attack_config[:patterns] || {}
      
      default_patterns = {
        sql_injection: [
          '(?i)(union.*select|insert.*into|delete.*from|drop.*table|update.*set|truncate.*table|alter.*table|create.*table)',
          "(?i)(exec.*xp_|sp_ |xp_)",
          '(?i)(--|;|#|\-\-|\;|\#)',
          "(?i)('.*?OR.*?'.*?=.*?'.*?|".*?OR.*?".*?=.*?".*?)"
        ],
        xss: [
          '(?i)(<script.*?>|<.*javascript:|onerror=|onload=|onclick=|onmouseover=)',
          '(?i)(alert\(|prompt\(|confirm\(|document\.|window\.)',
          '(?i)(%3Cscript|%3C/script|%3Ciframe|%3C/iframe)'
        ],
        path_traversal: [
          '(\\.\\./|\\.\\.\\\\|%2E%2E%2F|%2E%2E%5C)',
          '(etc/passwd|boot.ini|win.ini|system32)',
          '(proc/self/environ|proc/version)'
        ],
        command_injection: [
          '(?i)(;.*&|&&.*;|\\|.*\\||\\|\\|.*;)',
          '(?i)(ping.*|nslookup.*|curl.*|wget.*)',
          '(?i)(cmd\.exe|powershell\.exe|bash|sh -c)'
        ],
        suspicious_access: [
          '(?i)(/admin|/administrator|/wp-admin|/phpmyadmin|/mysqladmin)',
          '(?i)(/config\.|/web\.config|/\.env|/\.git|/\.svn)',
          '(?i)(/backup|/bak|/old|/test|/debug)'
        ]
      }
      
      merged = default_patterns.dup
      
      patterns.each do |type, type_patterns|
        if type_patterns.is_a?(Array)
          merged[type.to_sym] ||= []
          merged[type.to_sym].concat(type_patterns)
        end
      end
      
      merged
    end

    def extract_text_for_checking(parsed, log_entry)
      texts = []
      
      texts << parsed[:path] if parsed[:path]
      texts << parsed[:request] if parsed[:request]
      texts << parsed[:message] if parsed[:message]
      texts << parsed[:user_agent] if parsed[:user_agent]
      texts << parsed[:referrer] if parsed[:referrer]
      
      if log_entry[:raw_line]
        texts << log_entry[:raw_line]
      end
      
      texts.compact
    end

    def create_alert(attack_type, pattern, log_entry)
      severity = case attack_type.to_sym
                 when :sql_injection, :command_injection
                   'critical'
                 when :xss, :path_traversal
                   'high'
                 else
                   'warning'
                 end
      
      {
        id: SecureRandom.uuid,
        type: 'attack',
        attack_type: attack_type.to_s,
        pattern: pattern,
        service: log_entry[:service],
        severity: severity,
        message: "Potential #{attack_type} attack detected",
        timestamp: Time.now,
        context: {
          log_entry: log_entry
        }
      }
    end
  end
end
