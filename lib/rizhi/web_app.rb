require 'sinatra/base'
require 'sinatra/json'
require 'sinatra/cross_origin'
require 'chartkick'
require 'groupdate'

module Rizhi
  class WebApp < Sinatra::Base
    register Sinatra::CrossOrigin
    
    set :views, File.join(File.dirname(__FILE__), '..', '..', 'views')
    set :public_folder, File.join(File.dirname(__FILE__), '..', '..', 'public')
    
    configure do
      enable :cross_origin
    end
    
    before do
      content_type :json
      headers 'Access-Control-Allow-Origin' => '*'
      
      if settings.basic_auth_enabled
        protected!
      end
    end
    
    helpers do
      def metrics_store
        settings.metrics_store
      end
      
      def redis_store
        settings.redis_store
      end
      
      def influxdb_store
        settings.influxdb_store
      end
      
      def logger
        settings.logger
      end
      
      def protected!
        unless authorized?
          response['WWW-Authenticate'] = %(Basic realm="Restricted Area")
          throw(:halt, [401, "Not authorized\n"])
        end
      end
      
      def authorized?
        @auth ||=  Rack::Auth::Basic::Request.new(request.env)
        @auth.provided? && @auth.basic? && @auth.credentials && 
          @auth.credentials[0] == settings.basic_auth_user && 
          @auth.credentials[1] == settings.basic_auth_password
      end
    end
    
    get '/' do
      content_type :html
      erb :index
    end
    
    get '/api/health' do
      json status: 'ok', timestamp: Time.now
    end
    
    get '/api/services' do
      services = metrics_store.get_all_services
      json services: services
    end
    
    get '/api/services/:name/metrics' do
      service = params[:name]
      window = params[:window]&.to_i || 60
      
      metrics = metrics_store.get_metrics(service, window)
      
      qps_data = generate_qps_data(service, window)
      error_rate_data = generate_error_rate_data(service, window)
      status_distribution = generate_status_distribution(service, window)
      slow_requests = metrics_store.get_top_slow_requests(service, 20)
      
      json(
        service: service,
        window_seconds: window,
        metrics: metrics,
        qps_trend: qps_data,
        error_rate_trend: error_rate_data,
        status_distribution: status_distribution,
        slow_requests: slow_requests
      )
    end
    
    get '/api/services/:name/qps' do
      service = params[:name]
      minutes = params[:minutes]&.to_i || 60
      
      if influxdb_store
        data = influxdb_store.get_qps_trend(service, minutes)
      else
        data = generate_qps_data(service, minutes * 60)
      end
      
      json data: data
    end
    
    get '/api/services/:name/errors' do
      service = params[:name]
      minutes = params[:minutes]&.to_i || 60
      
      if influxdb_store
        data = influxdb_store.get_error_rate(service, minutes)
      else
        data = generate_error_rate_data(service, minutes * 60)
      end
      
      json data: data
    end
    
    get '/api/services/:name/slow-endpoints' do
      service = params[:name]
      limit = params[:limit]&.to_i || 10
      minutes = params[:minutes]&.to_i || 60
      
      if influxdb_store
        data = influxdb_store.get_top_slow_endpoints(service, limit, minutes)
      else
        data = generate_slow_endpoints_data(service, limit)
      end
      
      json data: data
    end
    
    get '/api/alerts' do
      service = params[:service]
      limit = params[:limit]&.to_i || 100
      
      if redis_store
        alerts = redis_store.get_recent_alerts(service, limit)
      else
        alerts = []
      end
      
      json alerts: alerts
    end
    
    get '/api/dashboard' do
      services = metrics_store.get_all_services
      
      overview = {
        total_services: services.size,
        total_requests: 0,
        total_errors: 0,
        avg_response_time: 0,
        qps: 0
      }
      
      service_stats = services.map do |service|
        metrics = metrics_store.get_metrics(service, 60)
        
        overview[:total_requests] += metrics[:request_count] || 0
        overview[:total_errors] += metrics[:error_count] || 0
        if metrics[:avg_duration]
          overview[:avg_response_time] = (overview[:avg_response_time] + metrics[:avg_duration]) / 2
        end
        overview[:qps] += metrics[:qps] || 0
        
        {
          service: service,
          request_count: metrics[:request_count] || 0,
          error_count: metrics[:error_count] || 0,
          error_rate: metrics[:error_rate] || 0,
          avg_duration: metrics[:avg_duration] || 0,
          qps: metrics[:qps] || 0,
          status: metrics[:error_rate].to_i > 10 ? 'critical' : (metrics[:error_rate].to_i > 5 ? 'warning' : 'healthy')
        }
      end
      
      json(
        overview: overview,
        services: service_stats,
        timestamp: Time.now
      )
    end
    
    get '/api/rules' do
      rules = if settings.alert_manager
        settings.alert_manager.get_rules
      else
        []
      end
      
      json rules: rules, count: rules.size
    end
    
    post '/api/rules/reload' do
      if settings.alert_manager
        success = settings.alert_manager.reload_rules
        if success
          json status: 'ok', message: 'Rules reloaded successfully'
        else
          status 500
          json status: 'error', message: 'Failed to reload rules'
        end
      else
        status 503
        json status: 'error', message: 'Alert manager not available'
      end
    end
    
    post '/api/rules' do
      begin
        rule_data = JSON.parse(request.body.read, symbolize_names: true)
        
        if settings.alert_manager
          success = settings.alert_manager.add_rule(rule_data)
          if success
            status 201
            json status: 'ok', message: 'Rule added successfully', rule: rule_data
          else
            status 400
            json status: 'error', message: 'Failed to add rule'
          end
        else
          status 503
          json status: 'error', message: 'Alert manager not available'
        end
      rescue JSON::ParserError => e
        status 400
        json status: 'error', message: "Invalid JSON: #{e.message}"
      end
    end
    
    delete '/api/rules/:name' do
      rule_name = params[:name]
      
      if settings.alert_manager
        success = settings.alert_manager.remove_rule(rule_name)
        if success
          json status: 'ok', message: "Rule '#{rule_name}' removed successfully"
        else
          status 404
          json status: 'error', message: "Rule '#{rule_name}' not found"
        end
      else
        status 503
        json status: 'error', message: 'Alert manager not available'
      end
    end
    
    private
    
    def generate_qps_data(service, window_seconds)
      data = []
      now = Time.now.to_i
      
      (0...60).each do |i|
        ts = now - (60 - i)
        service_metrics = metrics_store.instance_variable_get(:@metrics)[service]
        
        if service_metrics && service_metrics[:request_count]
          count = service_metrics[:request_count].select { |t, _| t >= ts && t < ts + 1 }.values.sum
          data << { time: Time.at(ts).strftime('%H:%M:%S'), qps: count }
        else
          data << { time: Time.at(ts).strftime('%H:%M:%S'), qps: 0 }
        end
      end
      
      data
    end
    
    def generate_error_rate_data(service, window_seconds)
      data = []
      now = Time.now.to_i
      
      (0...60).each do |i|
        ts = now - (60 - i)
        service_metrics = metrics_store.instance_variable_get(:@metrics)[service]
        
        if service_metrics
          total = service_metrics[:request_count]&.select { |t, _| t >= ts && t < ts + 1 }&.values&.sum || 0
          errors = service_metrics[:error_count]&.select { |t, _| t >= ts && t < ts + 1 }&.values&.sum || 0
          
          rate = total > 0 ? (errors.to_f / total * 100) : 0
          data << { time: Time.at(ts).strftime('%H:%M:%S'), error_rate: rate, total: total, errors: errors }
        else
          data << { time: Time.at(ts).strftime('%H:%M:%S'), error_rate: 0, total: 0, errors: 0 }
        end
      end
      
      data
    end
    
    def generate_status_distribution(service, window_seconds)
      service_metrics = metrics_store.instance_variable_get(:@metrics)[service]
      
      return [] unless service_metrics
      
      now = Time.now.to_i
      cutoff = now - window_seconds
      
      {
        '2xx' => sum_metric(service_metrics, :status_2xx, cutoff),
        '3xx' => sum_metric(service_metrics, :status_3xx, cutoff),
        '4xx' => sum_metric(service_metrics, :status_4xx, cutoff),
        '5xx' => sum_metric(service_metrics, :status_5xx, cutoff)
      }
    end
    
    def sum_metric(service_metrics, metric, cutoff)
      return 0 unless service_metrics[metric]
      
      service_metrics[metric].select { |t, _| t >= cutoff }.values.sum
    end
    
    def generate_slow_endpoints_data(service, limit)
      service_metrics = metrics_store.instance_variable_get(:@metrics)[service]
      
      return [] unless service_metrics && service_metrics[:paths]
      
      now = Time.now.to_i
      cutoff = now - 3600
      
      path_durations = Hash.new { |h, k| h[k] = { count: 0, total_duration: 0 } }
      
      service_metrics[:paths].each do |ts, paths|
        next if ts < cutoff
        
        paths.each do |path, count|
          path_durations[path][:count] += count
        end
      end
      
      slow_requests = metrics_store.get_top_slow_requests(service, 100)
      
      slow_requests.each do |req|
        if req[:path]
          path_durations[req[:path]][:total_duration] += req[:duration]
        end
      end
      
      endpoints = path_durations.map do |path, data|
        avg_duration = data[:count] > 0 ? data[:total_duration] / data[:count] : 0
        {
          path: path,
          avg_duration_ms: avg_duration,
          count: data[:count]
        }
      end
      
      endpoints.select { |e| e[:avg_duration_ms] > 100 }
               .sort_by { |e| -e[:avg_duration_ms] }
               .first(limit)
    end
  end
end
