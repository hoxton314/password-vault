# Generate a separate XcodeGen spec for a Personal Team in a dedicated checkout.
require 'yaml'
Dir.chdir File.expand_path('..', __dir__)
spec = YAML.safe_load(File.read('project.yml'))
targets = spec.fetch('targets')
targets.delete('AutoFill')
targets.delete('VaultKitTests')
app = targets.fetch('PasswordVault')
app.fetch('dependencies').reject! { |d| d['target'] == 'AutoFill' }
props = app.fetch('info').fetch('properties')
%w[PvaultAppGroup PvaultKeychainGroup].each { |key| props.delete(key) }
props['CFBundleDisplayName'] = 'pvault'
base = app.fetch('settings').fetch('base')
base.delete('CODE_SIGN_ENTITLEMENTS')
base['PRODUCT_BUNDLE_IDENTIFIER'] = '$(PVAULT_BUNDLE_PREFIX).personal'
spec['settings']['base']['SWIFT_ACTIVE_COMPILATION_CONDITIONS'] = '$(inherited) PVAULT_PERSONAL'
spec['schemes'] = { 'PasswordVault' => { 'build' => { 'targets' => { 'PasswordVault' => 'all' } } } }
File.write('personal.yml', YAML.dump(spec))
