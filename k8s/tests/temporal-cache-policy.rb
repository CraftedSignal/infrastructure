#!/usr/bin/env ruby
require 'yaml'
values = YAML.safe_load(File.read(File.join(__dir__, '../temporal/values-prod.yaml')))
base = YAML.safe_load(File.read(File.join(__dir__, '../temporal/values-base.yaml')))
server = values.fetch('server')
config = server.fetch('dynamicConfig')
setting = ->(name) do
  records = config.fetch(name) { abort "missing Temporal dynamic setting #{name}" }
  abort "#{name} must have a global value" unless records.length == 1 && records[0]['constraints'] == {}
  records[0].fetch('value')
end
abort 'history events cache must be shared across shards' unless setting.call('history.enableHostLevelEventsCache') == true
size = setting.call('history.eventsHostLevelCacheMaxSizeBytes')
abort "history events cache must be 32 MiB, got #{size.inspect}" unless size == 32 * 1024 * 1024
%w[history.cacheTTL history.eventsCacheTTL].each do |name|
  abort "#{name} must retain Temporal's default TTL" if config.key?(name) || base.dig('server', 'dynamicConfig', name)
end
evict = setting.call('history.cacheBackgroundEvict')
abort 'history cache must enable background expiry scanning' unless evict['Enabled'] == true
abort 'history cache expiry must run at least every minute' unless evict['LoopInterval'] == '1m'
abort 'history cache expiry must limit lock hold time' unless evict['MaxEntryPerCall'] == 1024
history = server.fetch('history')
rollout = history.fetch('deploymentStrategy').fetch('rollingUpdate')
abort 'history rollout must retain availability' unless history.fetch('replicaCount') >= 2 && rollout['maxUnavailable'] == 0 && rollout['maxSurge'] >= 1
puts 'Temporal history cache and rollout policy: OK'
