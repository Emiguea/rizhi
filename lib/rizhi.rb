require_relative 'rizhi/version'
require_relative 'rizhi/logger'
require_relative 'rizhi/config'
require_relative 'rizhi/metrics_store'
require_relative 'rizhi/redis_store'
require_relative 'rizhi/influxdb_store'
require_relative 'rizhi/log_collector'
require_relative 'rizhi/log_parser'
require_relative 'rizhi/threshold_detector'
require_relative 'rizhi/anomaly_detector'
require_relative 'rizhi/attack_detector'
require_relative 'rizhi/alert_manager'
require_relative 'rizhi/web_app'

module Rizhi
  class Engine
    def initialize(options = {})
      @config_file = options[:config] || find_config_file
      @config = Config.new(@config_file)
      
      global_config = @config[:global] || {}
      
      @logger = Logger.new(
        level: global_config[:log_level] || :info,
        log_file: global_config[:log_file]
      )
      
      @worker_threads = global_config[:worker_threads] || 4
      @queue_size = global_config[:queue_size] || 10000
      
      @queue = Queue.new
      @workers = []
      @running = false
      
      init_components
    end

    def start
      @logger.info('Starting Rizhi Engine...')
      @logger.info("Configuration loaded from: #{@config_file || 'defaults'}")
      
      @running = true
      
      @redis_store&.connect
      @influxdb_store&.connect
      
      @log_collector.start
      
      start_workers
      
      start_web_server if @config[:web] && @config[:web][:enabled] != false
      
      @logger.info('Rizhi Engine started successfully')
      
      wait_for_shutdown
    end

    def stop
      @logger.info('Stopping Rizhi Engine...')
      
      @running = false
      
      @log_collector.stop
      
      @workers.each do |worker|
        worker.join if worker.alive?
      end
      
      @redis_store&.disconnect
      @influxdb_store&.disconnect
      
      @logger.info('Rizhi Engine stopped')
    end

    private

    def find_config_file
      possible_paths = [
        File.join(Dir.pwd, 'config', 'config.yml'),
        File.join(Dir.pwd, 'config.yml'),
        File.join(ENV['HOME'], '.rizhi', 'config.yml')
      ]
      
      possible_paths.find { |path| File.exist?(path) }
    end

    def init_components
      @metrics_store = MetricsStore.new(@config, @logger)
      
      redis_config = @config[:persistence]&.[](:redis) || {}
      if redis_config[:enabled] != false
        @redis_store = RedisStore.new(@config[:persistence], @logger)
      end
      
      influxdb_config = @config[:persistence]&.[](:influxdb) || {}
      if influxdb_config[:enabled] != false
        @influxdb_store = InfluxDBStore.new(@config[:persistence], @logger)
      end
      
      @log_collector = LogCollector.new(@config, @queue, @logger)
      
      @log_parser = LogParser.new(@config, @logger)
      
      @threshold_detector = ThresholdDetector.new(@config, @metrics_store, @logger)
      
      anomaly_config = @config[:anomaly_detection] || {}
      if anomaly_config[:enabled] != false
        @anomaly_detector = AnomalyDetector.new(@config, @metrics_store, @logger)
      end
      
      attack_config = @config[:attack_detection] || {}
      if attack_config[:enabled] != false
        @attack_detector = AttackDetector.new(@config, @logger)
      end
      
      alerting_config = @config[:alerting] || {}
      if alerting_config[:enabled] != false
        @alert_manager = AlertManager.new(@config, @logger, @redis_store)
      end
    end

    def start_workers
      @logger.info("Starting #{@worker_threads} worker threads...")
      
      @worker_threads.times do |i|
        worker = Thread.new do
          worker_loop(i + 1)
        end
        
        @workers << worker
        @logger.debug("Worker #{i + 1} started")
      end
    end

    def worker_loop(worker_id)
      while @running
        begin
          log_entry = @queue.pop(true)
          process_log_entry(log_entry)
        rescue ThreadError
          sleep(0.1)
        rescue => e
          @logger.error("Worker #{worker_id} error: #{e.message}")
          @logger.error(e.backtrace.join("\n")) if e.backtrace
        end
      end
    end

    def process_log_entry(log_entry)
      parsed_entry = @log_parser.parse(log_entry)
      
      return unless parsed_entry && parsed_entry[:parsed]
      
      @metrics_store.record(parsed_entry)
      
      if @redis_store
        @redis_store.record_log_entry(parsed_entry)
      end
      
      if @influxdb_store
        @influxdb_store.record_log_metrics(parsed_entry)
      end
      
      alerts = []
      
      threshold_alerts = @threshold_detector.check(parsed_entry)
      alerts.concat(threshold_alerts)
      
      if @anomaly_detector
        anomaly_alerts = @anomaly_detector.check(parsed_entry)
        alerts.concat(anomaly_alerts)
      end
      
      if @attack_detector
        attack_alerts = @attack_detector.check(parsed_entry)
        alerts.concat(attack_alerts)
      end
      
      unless alerts.empty?
        if @redis_store
          @redis_store.record_alerts(alerts)
        end
        
        if @influxdb_store
          alerts.each do |alert|
            @influxdb_store.record_alert(alert)
          end
        end
        
        if @alert_manager
          @alert_manager.process(alerts)
        end
      end
    end

    def start_web_server
      web_config = @config[:web] || {}
      
      host = web_config[:host] || '0.0.0.0'
      port = web_config[:port] || 4567
      environment = web_config[:environment] || :production
      
      WebApp.set :server, :puma
      WebApp.set :bind, host
      WebApp.set :port, port
      WebApp.set :environment, environment
      
      WebApp.set :metrics_store, @metrics_store
      WebApp.set :redis_store, @redis_store
      WebApp.set :influxdb_store, @influxdb_store
      WebApp.set :logger, @logger
      WebApp.set :alert_manager, @alert_manager
      
      if web_config[:basic_auth] && web_config[:basic_auth][:enabled]
        WebApp.set :basic_auth_enabled, true
        WebApp.set :basic_auth_user, web_config[:basic_auth][:username] || 'admin'
        WebApp.set :basic_auth_password, web_config[:basic_auth][:password] || 'admin'
      else
        WebApp.set :basic_auth_enabled, false
      end
      
      Thread.new do
        begin
          @logger.info("Starting web server on #{host}:#{port}")
          WebApp.run!
        rescue => e
          @logger.error("Web server error: #{e.message}")
          @logger.error(e.backtrace.join("\n")) if e.backtrace
        end
      end
    end

    def wait_for_shutdown
      trap('INT') { stop }
      trap('TERM') { stop }
      
      while @running
        sleep(1)
      end
    end
  end
end
