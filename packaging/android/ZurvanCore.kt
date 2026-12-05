package com.zurvan.core

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

/**
 * Kotlin JNA binding for `libzurvan.so` (built with `cargo ndk --release --features mobile`).
 *
 * Add `net.java.dev.jna:jna:5.15.0@aar` to your Android `build.gradle.kts` and place
 * `libzurvan.so` in `app/src/main/jniLibs/<abi>/`.
 */
object ZurvanCore {
    private interface NativeLib : Library {
        fun zurvan_start_live(configUtf8: String, bindSockets: Int): Int
        fun zurvan_reload(configUtf8: String): Int
        fun zurvan_attach_tun_fd(fd: Int): Int
        fun zurvan_set_protect_path(pathUtf8: String?): Int
        fun zurvan_query_stats(): Pointer?
        fun zurvan_ping_uri(uriUtf8: String, timeoutMs: Long): Pointer?
        fun zurvan_version(): String
        fun zurvan_stop(): Int
        fun zurvan_free_string(ptr: Pointer?)
    }

    private val lib: NativeLib by lazy {
        Native.load("zurvan", NativeLib::class.java)
    }

    fun version(): String = lib.zurvan_version()

    fun attachTunFd(fd: Int): Int = lib.zurvan_attach_tun_fd(fd)

    fun setProtectPath(path: String?): Int = lib.zurvan_set_protect_path(path)

    fun startLive(configTomlOrJson: String): Int = lib.zurvan_start_live(configTomlOrJson, 1)

    fun reload(configTomlOrJson: String): Int = lib.zurvan_reload(configTomlOrJson)

    fun stop(): Int = lib.zurvan_stop()

    fun queryStatsJson(): String {
        val ptr = lib.zurvan_query_stats() ?: return "{}"
        return try {
            ptr.getString(0)
        } finally {
            lib.zurvan_free_string(ptr)
        }
    }

    fun pingUriJson(uri: String, timeoutMs: Long = 5_000L): String {
        val ptr = lib.zurvan_ping_uri(uri, timeoutMs) ?: return "{}"
        return try {
            ptr.getString(0)
        } finally {
            lib.zurvan_free_string(ptr)
        }
    }
}
