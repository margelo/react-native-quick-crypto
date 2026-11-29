require "json"

package = JSON.parse(File.read(File.join(__dir__, "package.json")))

# The React Native CLI still requires a podspec to discover iOS dependencies.
# Native sources and dependencies are built through Package.swift; CocoaPods
# builds are unsupported until margelo/nitro#2054 lands.
Pod::Spec.new do |s|
  s.name = "QuickCrypto"
  s.version = package["version"]
  s.summary = package["description"]
  s.homepage = package["homepage"]
  s.license = package["license"]
  s.authors = package["authors"]
  s.source = { :git => "https://github.com/margelo/react-native-quick-crypto.git", :tag => "#{s.version}" }
  s.ios.deployment_target = "16.0"
  s.osx.deployment_target = "13.0"
  s.tvos.deployment_target = "16.0"
  s.visionos.deployment_target = "1.0"
end
