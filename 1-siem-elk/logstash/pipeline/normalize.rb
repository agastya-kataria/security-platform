# Flatten Beats and lab records into the detector's explicit schema.
# Keep original input as an unindexed JSON string for investigation.
require 'json'
require 'time'

def filter(event)
  raw = event.to_hash
  source_host = raw['host'].is_a?(Hash) ? raw['host']['name'] : raw['host']
  out = { 'original' => JSON.generate(raw), 'ingested_at' => LogStash::Timestamp.now }
  if %w[windows linux].include?(raw['os']) && raw['host'].is_a?(String)
    raw.each { |k, v| out[k] = v unless %w[@version @metadata headers http url original ingested_at].include?(k) }
  elsif raw['winlog']
    win = raw['winlog']; data = win['event_data'] || {}
    code = (win['event_id'] || raw.dig('event', 'code')).to_s
    out.merge!('os' => 'windows', 'host' => source_host || win['computer_name'],
               '@timestamp' => raw['@timestamp'], 'event_code' => code,
               'user' => data['TargetUserName'] || data['SubjectUserName'] || data['User'],
               'source_ip' => data['IpAddress'] || data['SourceIp'],
               'dest_ip' => data['DestinationIp'], 'target_group_sid' => data['TargetSid'],
               'process_name' => data['Image'] || data['NewProcessName'],
               'process_id' => data['ProcessGuid'] || data['NewProcessId'],
               'command_line' => data['CommandLine'] || data['ScriptBlockText'],
               'message' => raw['message'] || "Windows event #{code}", 'event_type' => 'other')
    if %w[4624 4625].include?(code)
      out.merge!('event_type' => 'logon', 'status' => code == '4624' ? 'success' : 'failure')
    elsif code == '4688' || code == '4104' || (code == '1' && win['channel'].to_s.include?('Sysmon'))
      out['event_type'] = 'process_creation'
      out['process_name'] ||= 'powershell.exe' if code == '4104'
    elsif code == '3' && win['channel'].to_s.include?('Sysmon')
      out['event_type'] = 'network_connection'
    end
  else
    message = raw['message'].to_s
    out.merge!('os' => 'linux', 'host' => source_host || 'linux-lab',
               '@timestamp' => raw['@timestamp'], 'message' => message, 'event_type' => 'other')
    if m = message.match(/(?:Failed|Accepted) (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)/)
      out.merge!('user' => m[1], 'source_ip' => m[2], 'event_type' => 'logon',
                 'process_name' => 'sshd', 'status' => message.include?('Failed ') ? 'failure' : 'success')
    elsif m = message.match(/sudo(?:\[\d+\])?:\s*(\S+)\s*:.*COMMAND=(.+)/)
      out.merge!('user' => m[1], 'event_type' => 'sudo_exec', 'process_name' => 'sudo',
                 'command_line' => 'sudo ' + m[2].gsub('/usr/bin/', '').gsub('/bin/', ''))
    end
    if m = message.match(/\A(\d{4}-\d\d-\d\dT\S+)\s+(\S+)/)
      out['@timestamp'] = LogStash::Timestamp.new(Time.iso8601(m[1]))
      out['host'] = m[2]
    elsif m = message.match(/\A([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)/)
      parsed = Time.strptime("#{Time.now.utc.year} #{m[1]} UTC", '%Y %b %d %H:%M:%S %Z')
      parsed = Time.new(parsed.year - 1, parsed.month, parsed.day, parsed.hour, parsed.min, parsed.sec, '+00:00') if parsed > Time.now.utc + 86400
      out['@timestamp'] = LogStash::Timestamp.new(parsed)
      out['host'] = m[2]
    end
  end
  out['event_category'] = case out['event_type']
    when 'logon' then 'authentication'
    when 'process_creation', 'sudo_exec', 'setuid_binary', 'token_manipulation' then 'process'
    when 'network_connection' then 'network'
    else 'configuration'
  end
  out['severity'] ||= 'info'
  %w[source_ip dest_ip].each { |k| out.delete(k) if ['', '-', nil].include?(out[k]) }
  unless out['host'].is_a?(String) && out['@timestamp'] && out['event_type']
    out['tags'] = ['normalization_failure']
  end
  [LogStash::Event.new(out)]
rescue => error
  [LogStash::Event.new('original' => JSON.generate(raw), 'tags' => ['normalization_failure'],
                       'error' => error.message, '@timestamp' => LogStash::Timestamp.now)]
end
