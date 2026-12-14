package=openssl_linux
$(package)_version=3.5.9
$(package)_download_path=https://github.com/openssl/openssl/releases/download/openssl-$($(package)_version)
$(package)_file_name=openssl-$($(package)_version).tar.gz
$(package)_sha256_hash=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

# The daemon and CLI require libcrypto even without the GUI or BIP70. Use the
# same pinned source and feature-minimized static build as the Windows recipe.
define $(package)_set_vars
$(package)_config_env=CC="$($(package)_cc)" AR="$($(package)_ar)" RANLIB="$($(package)_ranlib)"
$(package)_config_opts=--prefix=$(host_prefix) --libdir=lib --openssldir=$(host_prefix)/etc/openssl
$(package)_config_opts+=no-shared no-apps no-tests no-docs no-dso no-module no-engine no-autoload-config no-legacy no-ssl
$(package)_config_opts+=$($(package)_cflags) $($(package)_cppflags) -fPIC -Wa,--noexecstack
$(package)_config_target_x86_64=linux-x86_64
$(package)_config_target_i686=linux-generic32
$(package)_config_target_arm=linux-generic32
$(package)_config_target_armv7l=linux-generic32
$(package)_config_target_aarch64=linux-generic64
$(package)_config_target_mipsel=linux-generic32
$(package)_config_target_mips=linux-generic32
$(package)_config_target_powerpc=linux-generic32
$(package)_config_target_riscv32=linux-generic32
$(package)_config_target_riscv64=linux-generic64
endef

define $(package)_config_cmds
  ./Configure $($(package)_config_target_$(host_arch)) $($(package)_config_opts)
endef

define $(package)_build_cmds
  $(MAKE) build_libs
endef

define $(package)_stage_cmds
  $(MAKE) DESTDIR=$($(package)_staging_dir) install_dev
endef
