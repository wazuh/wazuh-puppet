# Copyright (C) 2015, Wazuh Inc.
# Wazuh repository installation
class wazuh::repo (
) {

  case $facts['os']['family'] {
    'Debian' : {
      $wazuh_repo_url = 'https://packages.wazuh.com/4.x/apt'
      $repo_release = 'stable'

      if $facts['os']['distro']['codename'] =~ /(jessie|wheezy|stretch|buster|bullseye|bookworm|trixie|sid|precise|trusty|vivid|wily|xenial|yakketi|bionic|focal|groovy|jammy|noble|resolute)/
      and ! defined(Package['apt-transport-https']) and ! defined(Package['gnupg']) and ! defined(Package['gpg']) {
        ensure_packages(['apt-transport-https', 'gnupg', 'gpg'], { 'ensure' => 'present' })
      }

      # Create keyring directory if it doesn't exist
      file { '/usr/share/keyrings':
        ensure => directory,
        owner  => 'root',
        group  => 'root',
        mode   => '0755',
      }

      # Download and import GPG key using curl and gpg
      exec { 'download-wazuh-key':
        path    => ['/bin/', '/sbin/' , '/usr/bin/', '/usr/sbin/'],
        command => 'curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg',
        creates => '/usr/share/keyrings/wazuh.gpg',
        require => File['/usr/share/keyrings'],
      }

      # Ensure permissions on the keyring
      file { '/usr/share/keyrings/wazuh.gpg':
        ensure  => file,
        owner   => 'root',
        group   => 'root',
        mode    => '0644',
        require => Exec['download-wazuh-key'],
      }

      case $facts['os']['distro']['codename'] {
        /(jessie|wheezy|stretch|buster|bullseye|bookworm|trixie|sid|precise|trusty|vivid|wily|xenial|yakketi|bionic|focal|groovy|jammy|noble|resolute)/: {

          # Manage the APT source list file content using concat
          concat { '/etc/apt/sources.list.d/wazuh.list':
            ensure => present,
            owner  => 'root',
            group  => 'root',
            mode   => '0644',
            notify => Exec['apt-update'],
          }

          concat::fragment { 'wazuh-source':
            target  => '/etc/apt/sources.list.d/wazuh.list',
            content => "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${wazuh_repo_url} ${repo_release} main\n",
            order   => '01',
            require => File['/usr/share/keyrings/wazuh.gpg'],
            notify  => Exec['apt-update'],
          }
        }
        default: { fail('This ossec module has not been tested on your distribution (or lsb package not installed)') }
      }

      # Define an exec resource to run 'apt-get update'
      exec { 'apt-update':
        command     => 'apt-get update',
        refreshonly => true,
        path        => ['/bin', '/usr/bin'],
        require     => Concat['/etc/apt/sources.list.d/wazuh.list'],
      }
    }
    'Linux', 'RedHat', 'Suse' : {
      case $facts['os'][name] {
        /^(CentOS|RedHat|OracleLinux|Fedora|Amazon|AlmaLinux|Rocky|SLES)$/: {
          if ( $facts['os']['release']['full'] =~ /^5.*/ ) {
            $baseurl  = 'https://packages.wazuh.com/4.x/yum/5/'
            $gpgkey   = 'http://packages.wazuh.com/key/GPG-KEY-WAZUH'
          } else {
            $baseurl  = 'https://packages.wazuh.com/4.x/yum/'
            $gpgkey   = 'https://packages.wazuh.com/key/GPG-KEY-WAZUH'
          }
        }
        default: { fail('This Wazuh module has not been tested on your distribution.') }
      }
      # Set up Wazuh repo
      case $facts['os'][name] {
        /^(CentOS|RedHat|OracleLinux|Fedora|Amazon|AlmaLinux|Rocky)$/: {
          yumrepo { 'wazuh':
            descr    => 'WAZUH Repository - www.wazuh.com',
            enabled  => true,
            gpgcheck => 1,
            gpgkey   => $gpgkey,
            baseurl  => $baseurl,
          }
        }
        /^(SLES)$/: {
          zypprepo { 'wazuh':
            ensure        => present,
            name          => 'WAZUH OSSEC Repository - www.wazuh.com',
            enabled       => 1,
            gpgcheck      => 0,
            repo_gpgcheck => 0,
            pkg_gpgcheck  => 0,
            gpgkey        => $gpgkey,
            baseurl       => $baseurl,
          }
        }
        default: { fail('This ossec module has not been tested on your Operating System)') }
      }
    }
    default: { fail('This ossec module has not been tested on your Operating System)') }
  }

  # Make sure the repository is configured (and, on Debian, apt-get update has
  # run) before any Wazuh component package is installed, whatever the order in
  # which the classes are declared. Scoped by class tag: tagging by 'wazuh' or
  # 'repo' would also match the packages declared in this class
  # (apt-transport-https, gnupg, gpg) and create a dependency cycle.
  Class['wazuh::repo'] -> Package <| tag == 'wazuh::agent'
    or tag == 'wazuh::manager'
    or tag == 'wazuh::indexer'
    or tag == 'wazuh::dashboard'
    or tag == 'wazuh::filebeat_oss' |>
}
