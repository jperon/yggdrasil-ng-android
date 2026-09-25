#![deny(unsafe_op_in_unsafe_fn)]

use jni::objects::{JClass, JString};
use jni::JNIEnv;

const TOML_DEFAULT: &str = "private_key = \"\"\npeers = []\nlisten = []\nadmin_listen = \"none\"\nif_name = \"none\"\nif_mtu = 65535\nnode_info_privacy = false\nallowed_public_keys = []\n\n[node_info]\nname = \"\"\n\n[[multicast_interfaces]]\nregex = \".*\"\nbeacon = true\nlisten = true\npassword = \"\"\n";

#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(
    _vm: jni::JavaVM,
    _reserved: *mut std::ffi::c_void,
) -> jni::sys::jint {
    jni::sys::JNI_VERSION_1_6
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_start(
    _env: JNIEnv, _class: JClass, _config_toml: JString,
) -> jni::sys::jboolean {
    jni::sys::JNI_TRUE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_sendBuffer(
    _env: JNIEnv, _class: JClass, _buf: jni::sys::jbyteArray, _length: jni::sys::jint,
) -> jni::sys::jboolean {
    jni::sys::JNI_FALSE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_recvBuffer(
    _env: JNIEnv, _class: JClass, _buf: jni::sys::jbyteArray,
) -> jni::sys::jint {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stop(
    _env: JNIEnv, _class: JClass,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_retryPeersNow(
    _env: JNIEnv, _class: JClass,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_startSocks(
    _env: JNIEnv, _class: JClass, _listen_addr: JString,
) -> jni::sys::jboolean {
    jni::sys::JNI_FALSE
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_stopSocks(
    _env: JNIEnv, _class: JClass,
) {
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_socksAddress(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string("").unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getPeersJSON(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string("[]").unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getAddress(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string("").unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getSubnet(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string("").unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_generateConfig(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string(TOML_DEFAULT).unwrap().into_raw()
}

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_eu_neilalexander_yggdrasil_NativeBridge_getVersion(
    env: JNIEnv, _class: JClass,
) -> jni::sys::jstring {
    env.new_string("ng-0.1.0-android").unwrap().into_raw()
}
