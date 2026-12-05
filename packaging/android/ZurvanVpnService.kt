package com.zurvan.core

import android.content.Intent
import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/**
 * Reference Android [VpnService] integrating Zurvan's `libzurvan.so` with:
 * - Zero-root `VpnService.Builder.establish()` TUN FD handoff (`ZurvanCore.attachTunFd`)
 * - Automatic `VpnService.protect(fd)` over a local `SCM_RIGHTS` Unix socket (`protect_path`)
 * - Split-DNS / FakeIP (`172.19.0.2`) and IPv4 + IPv6 dual-stack routing
 * - Guaranteed teardown on [onRevoke] and [onDestroy]
 */
class ZurvanVpnService : VpnService() {
    companion object {
        private const val TAG = "ZurvanVpnService"
        const val EXTRA_CONFIG = "zurvan_config"
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var protectServer: LocalServerSocket? = null
    private val running = AtomicBoolean(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val config = intent?.getStringExtra(EXTRA_CONFIG) ?: return START_NOT_STICKY
        stopVpn()

        val protectPath = File(filesDir, "zurvan_protect.sock").absolutePath
        startProtectServer(protectPath)
        ZurvanCore.setProtectPath(protectPath)

        val pfd = Builder()
            .setSession("Zurvan")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addDnsServer("172.19.0.2")
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDisallowedApplication(packageName)
            .establish()

        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null (VPN permission not granted)")
            stopVpn()
            return START_NOT_STICKY
        }

        tunPfd = pfd
        ZurvanCore.attachTunFd(pfd.fd)
        val rc = ZurvanCore.startLive(config)
        if (rc != 0) {
            Log.e(TAG, "ZurvanCore.startLive failed with code $rc")
            stopVpn()
            return START_NOT_STICKY
        }

        Log.i(TAG, "Zurvan VPN started (version=${ZurvanCore.version()}, tunFd=${pfd.fd})")
        return START_STICKY
    }

    private fun startProtectServer(path: String) {
        File(path).delete()
        running.set(true)
        val bindSock = LocalSocket()
        bindSock.bind(LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM))
        val server = LocalServerSocket(bindSock.fileDescriptor)
        protectServer = server

        thread(name = "zurvan-protect-srv", isDaemon = true) {
            while (running.get()) {
                try {
                    val client = server.accept()
                    client.use { conn ->
                        val buf = ByteArray(1)
                        conn.inputStream.read(buf)
                        val fds = conn.ancillaryFileDescriptors
                        var ok = false
                        if (fds != null && fds.isNotEmpty()) {
                            for ((idx, fd) in fds.withIndex()) {
                                try {
                                    if (idx == 0) {
                                        val pfd = ParcelFileDescriptor.dup(fd)
                                        ok = pfd.use { protect(it.fd) }
                                    }
                                } finally {
                                    runCatching { android.system.Os.close(fd) }
                                }
                            }
                        }
                        conn.outputStream.write(if (ok) 0 else 1)
                        conn.outputStream.flush()
                    }
                } catch (_: Exception) {
                    if (running.get()) {
                        Log.w(TAG, "protect socket accept error")
                    }
                }
            }
        }
    }

    private fun stopVpn() {
        running.set(false)
        ZurvanCore.stop()
        runCatching { protectServer?.close() }
        protectServer = null
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }
}
