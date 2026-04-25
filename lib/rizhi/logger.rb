module Rizhi
  class Logger
    SEVERITY = {
      debug: 0,
      info: 1,
      warn: 2,
      error: 3,
      fatal: 4
    }

    def initialize(options = {})
      @level = options[:level] || :info
      @output = options[:output] || $stdout
      @log_file = options[:log_file]
      @severity = SEVERITY[@level] || SEVERITY[:info]
      
      if @log_file
        @file_output = File.open(@log_file, 'a')
        @file_output.sync = true
      end
    end

    def debug(message)
      log(:debug, message)
    end

    def info(message)
      log(:info, message)
    end

    def warn(message)
      log(:warn, message)
    end

    def error(message)
      log(:error, message)
    end

    def fatal(message)
      log(:fatal, message)
    end

    private

    def log(severity, message)
      return if SEVERITY[severity] < @severity
      
      timestamp = Time.now.strftime('%Y-%m-%d %H:%M:%S')
      log_line = "[#{timestamp}] [#{severity.upcase}] #{message}"
      
      @output.puts(log_line) if @output
      @file_output.puts(log_line) if @file_output
    end
  end
end
