Pod::Spec.new do |s|
  s.name             = 'scomm_crypto'
  s.version          = '0.1.0'
  s.summary          = 'Scomm crypto FFI plugin (OpenPGP, S/MIME, primitives)'
  s.description      = 'Loads the scomm_crypto cdylib (OpenPGP, S/MIME and primitives).'
  s.homepage         = 'https://github.com/scomm-ai/scomm-crypto'
  # Type only. A :file path is resolved from the Flutter plugin symlink
  # (ios/.symlinks/plugins/...), not from this repository root.
  s.license          = { :type => 'LGPL-2.0-or-later' }
  s.author           = { 'Scomm.AI' => 'hello@scomm.ai' }
  s.source           = { :path => '.' }
  s.source_files     = 'scomm_crypto/Sources/scomm_crypto/**/*'
  s.vendored_frameworks = 'scomm_crypto/Frameworks/libscomm_crypto.xcframework'
  s.dependency 'Flutter'
  s.platform = :ios, '14.0'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386 x86_64',
  }
  s.swift_version = '5.0'
end
