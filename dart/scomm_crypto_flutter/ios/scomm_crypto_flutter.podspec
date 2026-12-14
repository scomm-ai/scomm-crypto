Pod::Spec.new do |s|
  s.name             = 'scomm_crypto_flutter'
  s.version          = '0.1.0'
  s.summary          = 'Flutter integrations for scomm_crypto device certificates'
  s.description      = 'Managed identities for the scomm_crypto engine on iOS.'
  s.homepage         = 'https://github.com/scomm-ai/scomm-crypto'
  s.license          = { :type => 'LGPL-2.0-or-later' }
  s.author           = { 'Scomm.AI' => 'hello@scomm.ai' }
  s.source           = { :path => '.' }
  s.source_files     = 'Classes/**/*'
  s.dependency 'Flutter'
  s.dependency 'scomm_crypto'
  s.platform = :ios, '14.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.swift_version = '5.0'
end
