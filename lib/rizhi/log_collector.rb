require 'file-tail'
require 'concurrent'

module Rizhi
  class LogCollector
    def initialize(config, queue, logger)
      @config = config
      @queue = queue
      @logger = logger
      @collectors = []
      @running = false
    end

    def start
      @running = true
      @logger.info('Starting log collectors...')
      
      log_sources = @config[:log_sources] || {}
      
      log_sources.each do |name, source_config|
        next unless source_config[:enabled]
        
        collector_thread = Thread.new do
          collect_logs(name, source_config)
        end
        
        @collectors << collector_thread
        @logger.info("Started log collector for: #{name}")
      end
      
      @logger.info("All log collectors started. Total: #{@collectors.size}")
    end

    def stop
      @running = false
      @logger.info('Stopping log collectors...')
      
      @collectors.each do |collector|
        collector.join if collector.alive?
      end
      
      @logger.info('All log collectors stopped')
    end

    private

    def collect_logs(source_name, source_config)
      path = source_config[:path]
      type = source_config[:type]
      service = source_config[:service] || 'unknown'
      tags = source_config[:tags] || []
      
      unless File.exist?(path)
        @logger.warn("Log file not found: #{path}")
        return
      end

      begin
        File::Tail::Logfile.tail(path, :backward => 0) do |line|
          break unless @running
          
          log_entry = {
            source: source_name,
            type: type,
            service: service,
            tags: tags,
            raw_line: line,
            collected_at: Time.now.to_f
          }
          
          begin
            @queue.push(log_entry, timeout: 1)
          rescue ThreadError
            @logger.warn("Queue is full, dropping log entry from #{source_name}")
          end
        end
      rescue => e
        @logger.error("Error in log collector #{source_name}: #{e.message}")
        @logger.error(e.backtrace.join("\n")) if e.backtrace
      end
    end
  end
end
