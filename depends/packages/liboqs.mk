package=liboqs
$(package)_version=0.14.0
$(package)_download_path=https://github.com/open-quantum-safe/liboqs/archive/refs/tags
$(package)_download_file=$($(package)_version).zip
$(package)_file_name=liboqs-$($(package)_version).zip
$(package)_sha256_hash=ba7d635e4cb87875c35a5e0145ec40228843f12b29c9952c334c08a353c44496
$(package)_source_commit=94b421ebb82405c843dba4e9aa521a56ee5a333d

define $(package)_set_vars
  $(package)_config_opts=-DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$($($(package)_type)_prefix)
  $(package)_config_opts+=-DCMAKE_SYSTEM_PROCESSOR=$(host_arch)
  $(package)_config_opts+=-DBUILD_SHARED_LIBS=OFF -DOQS_MINIMAL_BUILD='SIG_ml_dsa_44;SIG_ml_dsa_65'
  $(package)_config_opts+=-DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic
  $(package)_config_opts_linux=-DCMAKE_SYSTEM_NAME=Linux
  $(package)_config_opts_mingw32=-DCMAKE_SYSTEM_NAME=Windows
  $(package)_config_opts_darwin=-DCMAKE_SYSTEM_NAME=Darwin
endef

define $(package)_extract_cmds
  mkdir -p $($(package)_extract_dir) && \
  echo "$($(package)_sha256_hash)  $($(package)_source)" > .$($(package)_file_name).hash && \
  $(build_SHA256SUM) -c .$($(package)_file_name).hash && \
  test "`unzip -z $($(package)_source) | tail -n 1`" = "$($(package)_source_commit)" && \
  unzip -q $($(package)_source) && \
  cp -a liboqs-$($(package)_version)/. . && \
  rm -rf liboqs-$($(package)_version) .$($(package)_file_name).hash
endef

define $(package)_config_cmds
  CC="$($(package)_cc)" CXX="$($(package)_cxx)" \
  CFLAGS="$($(package)_cflags) $($(package)_cppflags)" \
  CXXFLAGS="$($(package)_cxxflags) $($(package)_cppflags)" \
  LDFLAGS="$($(package)_ldflags)" cmake -S . -B build $($(package)_config_opts)
endef

define $(package)_build_cmds
  cmake --build build --parallel 2
endef

define $(package)_stage_cmds
  DESTDIR=$($(package)_staging_dir) cmake --install build
endef
