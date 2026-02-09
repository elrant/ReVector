package org.matrix.vector.daemon.env

import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.net.LocalServerSocket
import android.os.Build
import android.os.FileObserver
import android.os.SELinux
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import android.util.Log
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Paths
import kotlinx.coroutines.launch
import org.matrix.vector.ipc.IManagerService
import org.matrix.vector.daemon.VectorDaemon
import org.matrix.vector.daemon.data.FileSystem

private const val TAG = "VectorDex2Oat"

// Wrapper states mirrored directly from the IManagerService AIDL contract.
val DEX2OAT_OK = IManagerService.DEX2OAT_OK
val DEX2OAT_MOUNT_FAILED = IManagerService.DEX2OAT_MOUNT_FAILED
val DEX2OAT_SEPOLICY_INCORRECT = IManagerService.DEX2OAT_SEPOLICY_INCORRECT
val DEX2OAT_SELINUX_PERMISSIVE = IManagerService.DEX2OAT_SELINUX_PERMISSIVE
val DEX2OAT_CRASHED = IManagerService.DEX2OAT_CRASHED

object Dex2OatServer {
  private const val WRAPPER32 = "bin/dex2oat32"
  private const val WRAPPER64 = "bin/dex2oat64"
  private const val HOOKER32 = "bin/liboat_hook32.so"
  private const val HOOKER64 = "bin/liboat_hook64.so"

  private val dex2oatArray = arrayOfNulls<String>(6)
  private val fdArray = arrayOfNulls<FileDescriptor>(6)

  @Volatile
  var compatibility = DEX2OAT_OK
    private set

  private external fun doMountNative(
      enabled: Boolean,
      r32: String?,
      d32: String?,
      r64: String?,
      d64: String?
  )

  private external fun setSockCreateContext(context: String?): Boolean

  private external fun getSockPath(): String

  /** The nodes whose writes mean the SELinux state this daemon depends on may have moved. */
  private val SELINUX_NODES = listOf("/sys/fs/selinux/enforce", "/sys/fs/selinux/policy")

  /**
   * Watches [SELINUX_NODES] on every release this daemon runs on.
   *
   * `FileObserver(List<File>, int)` is API 29 and the minimum here is 27, where the only
   * constructors are the single-path ones -- deprecated in 29 precisely because they were replaced
   * by these. So below 29 this is one observer per node, and `stopWatching` has to reach all of
   * them, which is why the two live behind an object rather than being a `FileObserver` itself.
   */
  private object SelinuxObserver {
    private val observers: List<FileObserver> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
          listOf(
              object : FileObserver(SELINUX_NODES.map(::File), FileObserver.CLOSE_WRITE) {
                override fun onEvent(event: Int, path: String?) = onSelinuxEvent()
              })
        } else {
          SELINUX_NODES.map { node ->
            @Suppress("DEPRECATION")
            object : FileObserver(node, FileObserver.CLOSE_WRITE) {
              override fun onEvent(event: Int, path: String?) = onSelinuxEvent()
            }
          }
        }

    fun startWatching() = observers.forEach(FileObserver::startWatching)

    fun stopWatching() = observers.forEach(FileObserver::stopWatching)
  }

  private fun onSelinuxEvent() {
    synchronized(this) {
      if (compatibility == DEX2OAT_CRASHED) {
        SelinuxObserver.stopWatching()
        return
      }

      val enforcing =
          runCatching {
                Files.newInputStream(Paths.get("/sys/fs/selinux/enforce")).use {
                  it.read() == '1'.code
                }
              }
              .getOrDefault(false)

      when {
        !enforcing -> {
          if (compatibility == DEX2OAT_OK) doMount(false)
          compatibility = DEX2OAT_SELINUX_PERMISSIVE
        }
        hasSePolicyErrors() -> {
          if (compatibility == DEX2OAT_OK) doMount(false)
          compatibility = DEX2OAT_SEPOLICY_INCORRECT
        }
        compatibility != DEX2OAT_OK -> {
          doMount(true)
          if (notMounted()) {
            doMount(false)
            compatibility = DEX2OAT_MOUNT_FAILED
            SelinuxObserver.stopWatching()
          } else {
            compatibility = DEX2OAT_OK
          }
        }
      }
    }
  }

  init {
    // Android 10 vs 11+ path differences
    if (Build.VERSION.SDK_INT == Build.VERSION_CODES.Q) {
      checkAndAddDex2Oat("/apex/com.android.runtime/bin/dex2oat")
      checkAndAddDex2Oat("/apex/com.android.runtime/bin/dex2oatd")
      checkAndAddDex2Oat("/apex/com.android.runtime/bin/dex2oat64")
      checkAndAddDex2Oat("/apex/com.android.runtime/bin/dex2oatd64")
    } else {
      checkAndAddDex2Oat("/apex/com.android.art/bin/dex2oat32")
      checkAndAddDex2Oat("/apex/com.android.art/bin/dex2oatd32")
      checkAndAddDex2Oat("/apex/com.android.art/bin/dex2oat64")
      checkAndAddDex2Oat("/apex/com.android.art/bin/dex2oatd64")
    }

    openDex2oat(4, "/data/adb/modules/zygisk_vector/bin/liboat_hook32.so")
    openDex2oat(5, "/data/adb/modules/zygisk_vector/bin/liboat_hook64.so")
  }

  private fun hasSePolicyErrors(): Boolean {
    return SELinux.checkSELinuxAccess(
        "u:r:untrusted_app:s0", "u:object_r:dex2oat_exec:s0", "file", "execute") ||
        SELinux.checkSELinuxAccess(
            "u:r:untrusted_app:s0", "u:object_r:dex2oat_exec:s0", "file", "execute_no_trans")
  }

  private fun openDex2oat(id: Int, path: String) {
    runCatching {
      fdArray[id] = Os.open(path, OsConstants.O_RDONLY, 0)
      dex2oatArray[id] = path
    }
  }

  private fun checkAndAddDex2Oat(path: String) {
    val file = File(path)
    if (!file.exists()) return

    runCatching {
          FileInputStream(file).use { fis ->
            val header = ByteArray(5)
            if (fis.read(header) != 5) return
            // Verify ELF Magic: 0x7F 'E' 'L' 'F'
            if (header[0] != 0x7F.toByte() ||
                header[1] != 'E'.code.toByte() ||
                header[2] != 'L'.code.toByte() ||
                header[3] != 'F'.code.toByte())
                return

            val is32Bit = header[4] == 1.toByte()
            val is64Bit = header[4] == 2.toByte()
            val isDebug = path.contains("dex2oatd")

            val index =
                when {
                  is32Bit -> if (isDebug) 1 else 0
                  is64Bit -> if (isDebug) 3 else 2
                  else -> -1
                }

            if (index != -1 && dex2oatArray[index] == null) {
              dex2oatArray[index] = path
              fdArray[index] = Os.open(path, OsConstants.O_RDONLY, 0)
              Log.i(TAG, "Detected $path -> Assigned Index $index")
            }
          }
        }
        .onFailure { dex2oatArray[dex2oatArray.indexOf(path)] = null }
  }

  private fun notMounted(): Boolean {
    for (i in 0 until 4) {
      val bin = dex2oatArray[i] ?: continue
      try {
        val apex = Os.stat("/proc/1/root$bin")
        val wrapper = Os.stat(if (i < 2) WRAPPER32 else WRAPPER64)
        if (apex.st_dev != wrapper.st_dev || apex.st_ino != wrapper.st_ino) {
          return true
        }
      } catch (e: ErrnoException) {
        return true
      }
    }
    return false
  }

  private fun doMount(enabled: Boolean) {
    doMountNative(enabled, dex2oatArray[0], dex2oatArray[1], dex2oatArray[2], dex2oatArray[3])
  }

  private fun isInDenylistFromClasspathDirKotlin(classpathDirArg: String): Boolean {
    val pkg = DenylistManager.getPkgFromClasspathArg(classpathDirArg)
    if (pkg == null) {
      Log.w(TAG, "Unknown classpath dir: $classpathDirArg")
      return false
    }

    // ignore sandbox packages (match original C behavior)
    if (pkg == "com.android.sdksandbox" || pkg == "com.google.android.sdksandbox") {
      return false
    }

    // Stat app data dir: /data/data/<pkg> or /data/user_de/0/<pkg>
    val st: StructStat =
        try {
          try {
            Os.stat("/data/data/$pkg")
          } catch (_: ErrnoException) {
            Os.stat("/data/user_de/0/$pkg")
          }
        } catch (e: ErrnoException) {
          Log.w(TAG, "Failed to stat /data/data and /data/user_de/0 for: $pkg", e)
          return false
        }

    val scopeUserId = st.st_uid / 100000

    return try {
      SQLiteDatabase.openDatabase(
              FileSystem.dbPath.absolutePath, null, SQLiteDatabase.OPEN_READONLY)
          .use { db ->
            db.rawQuery(
                    "SELECT 1 FROM scope INNER JOIN modules ON scope.mid = modules.mid " +
                        "WHERE scope.app_pkg_name = ? AND scope.user_id = ? AND modules.enabled = 1 " +
                        "UNION SELECT 1 FROM modules WHERE module_pkg_name = ? AND enabled = 1 LIMIT 1;",
                    arrayOf(pkg, scopeUserId.toString(), pkg))
                .use { cursor ->
                  // If found -> targeted by module -> NOT in denylist -> return false
                  // If not found -> NOT targeted -> in denylist -> return true
                  !cursor.moveToFirst()
                }
          }
    } catch (e: SQLiteException) {
      Log.e(TAG, "Failed to open/query modules_config.db", e)
      // Conservative: on DB error treat as in denylist (do not inject)
      true
    }
  }

  fun start() {
    if (notMounted()) {
      doMount(true)
      if (notMounted()) {
        doMount(false)
        compatibility = DEX2OAT_MOUNT_FAILED
        return
      }
    }

    SelinuxObserver.startWatching()
    onSelinuxEvent()

    // Run the socket accept loop in an IO coroutine
    VectorDaemon.scope.launch { runSocketLoop() }
  }

  private fun readInt(input: InputStream): Int {
    val intBytes = ByteArray(4)
    val bytesRead = input.read(intBytes)
    if (bytesRead != 4) {
      Log.w(TAG, "Failed to read a full 4-byte integer. Read $bytesRead bytes.")
      return -1
    }
    return ByteBuffer.wrap(intBytes).order(ByteOrder.LITTLE_ENDIAN).int
  }

  private fun writeInt(output: OutputStream, value: Int) {
    val buffer = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
    buffer.putInt(value)
    output.write(buffer.array())
  }

  private fun runSocketLoop() {
    Log.i(TAG, "Dex2oat wrapper daemon start")
    val sockPath = getSockPath()
    Log.d(TAG, "wrapper path: $sockPath")

    val xposedFile = "u:object_r:xposed_file:s0"
    val dex2oatExec = "u:object_r:dex2oat_exec:s0"

    if (SELinux.checkSELinuxAccess("u:r:dex2oat:s0", dex2oatExec, "file", "execute_no_trans")) {
      SELinux.setFileContext(WRAPPER32, dex2oatExec)
      SELinux.setFileContext(WRAPPER64, dex2oatExec)
      setSockCreateContext("u:r:dex2oat:s0")
    } else {
      SELinux.setFileContext(WRAPPER32, xposedFile)
      SELinux.setFileContext(WRAPPER64, xposedFile)
      setSockCreateContext("u:r:installd:s0")
    }
    SELinux.setFileContext(HOOKER32, xposedFile)
    SELinux.setFileContext(HOOKER64, xposedFile)

    runCatching {
          // Closed by hand rather than with `use`: LocalServerSocket only implements Closeable
          // from API 28, and this daemon runs from 27. The client socket below has implemented it
          // since 17, so that one keeps `use`.
          val server = LocalServerSocket(sockPath)
          try {
            setSockCreateContext(null)
            while (true) {
              // This blocks until the C++ wrapper connects
              server.accept().use { client ->
                val input = client.inputStream
                val output = client.outputStream
                val op = readInt(input)
                if (op < 0) {
                  Log.w(TAG, "Dex2oat wrapper daemon received incomplete or invalid operation code.")
                  return@use
                }

                when (op) {
                  1 -> {
                    val id = readInt(input)
                    if (id !in fdArray.indices || fdArray[id] == null) {
                      Log.w(TAG, "Dex2oat wrapper daemon accept client with invalid id: $id")
                      return@use
                    }
                    client.setFileDescriptorsForSend(arrayOf(fdArray[id]!!))
                    writeInt(output, 1)
                    Log.d(TAG, "Sent fd of ${dex2oatArray[id]}")
                  }
                  2 -> {
                    val classpathDirLen = readInt(input)
                    if (classpathDirLen < 0 || classpathDirLen > 1024) {
                      Log.w(
                          TAG,
                          "Dex2oat wrapper daemon received invalid classpath dir length: $classpathDirLen")
                      return@use
                    }
                    Log.d(TAG, "Received classpath dir length: $classpathDirLen")

                    val classpathDirBytes = ByteArray(classpathDirLen)
                    val bytesRead = input.read(classpathDirBytes)
                    if (bytesRead != classpathDirLen) {
                      Log.w(
                          TAG,
                          "Dex2oat wrapper daemon received incomplete classpath dir. Expected: $classpathDirLen, Read: $bytesRead")
                      return@use
                    }

                    val classpathDirArg = String(classpathDirBytes)
                    if (classpathDirArg.isEmpty() && classpathDirLen > 0) {
                      Log.w(
                          TAG,
                          "Dex2oat wrapper daemon received empty classpath dir despite reported length: $classpathDirLen")
                      return@use
                    }

                    Log.d(TAG, "Received classpath dir: $classpathDirArg")

                    val isDenied = isInDenylistFromClasspathDirKotlin(classpathDirArg)
                    writeInt(output, if (isDenied) 1 else 0)
                    Log.d(
                        TAG,
                        "Process is ${if (isDenied) "denied" else "allowed"} for injected dex2oat")
                  }
                  else -> {
                    Log.w(TAG, "Dex2oat wrapper daemon received unknown operation: $op")
                  }
                }
              }
            }
          } finally {
            server.close()
          }
        }
        .onFailure {
          Log.e(TAG, "Dex2oat wrapper daemon crashed", it)
          if (compatibility == DEX2OAT_OK) {
            doMount(false)
            compatibility = DEX2OAT_CRASHED
          }
        }
  }
}
