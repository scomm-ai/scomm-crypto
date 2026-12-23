package ai.scomm.crypto

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.KeyChain
import android.security.KeyChainException
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.math.BigInteger
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/**
 * Android KeyChain keys for scomm_crypto's ExternalKeyStore (secMail10
 * openspec `refactor-device-key-stores`; first `add-android-keychain-keys`).
 *
 * The user picks a certificate in the system chooser, which grants the app
 * that alias; the engine asks for the private-key operations it needs and
 * this plugin performs them with Android's crypto APIs. No key is exported
 * or stored; aliases are names the application keeps. Nothing here logs
 * keys, inputs or outputs.
 */
class ScommCryptoFlutterPlugin : FlutterPlugin, ActivityAware {
    private var channel: MethodChannel? = null
    private var activity: Activity? = null
    private var receiver: BroadcastReceiver? = null
    private val main = Handler(Looper.getMainLooper())

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        // Dart opens the library too, but only this shows it the Java classes
        // (VaultKeyStore).
        System.loadLibrary("scomm_crypto")
        channel = MethodChannel(binding.binaryMessenger, CHANNEL).also {
            it.setMethodCallHandler(::onCall)
        }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel?.setMethodCallHandler(null)
        channel = null
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() = detachActivity()

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivity() = detachActivity()

    private fun detachActivity() {
        receiver?.let { activity?.unregisterReceiver(it) }
        receiver = null
        activity = null
    }

    private fun onCall(call: MethodCall, result: MethodChannel.Result) {
        val a = activity ?: return result.error("unavailable", null, null)
        when (call.method) {
            "choose" -> choose(a, call.argument<String>("alias"), result)
            "chain" -> background(result) { chain(a, call.argument<String>("alias")!!) }
            "perform" -> background(result) {
                perform(
                    a,
                    call.argument<String>("alias")!!,
                    call.argument<List<Map<String, Any>>>("requests")!!,
                )
            }
            "watch" -> {
                watch(a)
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    /** The system chooser, filtered to RSA and EC keys; null when cancelled. */
    private fun choose(a: Activity, preselect: String?, result: MethodChannel.Result) {
        KeyChain.choosePrivateKeyAlias(
            a,
            { alias -> main.post { result.success(alias) } },
            arrayOf("RSA", "EC"),
            null,
            null,
            preselect,
        )
    }

    /** The certificate chain's DER, leaf first; null when the key is gone. */
    private fun chain(a: Activity, alias: String): List<ByteArray>? =
        KeyChain.getCertificateChain(a, alias)?.map { it.encoded }

    /** Performs the engine's requests with the key of [alias], in order. */
    private fun perform(a: Activity, alias: String, requests: List<Map<String, Any>>): List<ByteArray> {
        val key: PrivateKey = KeyChain.getPrivateKey(a, alias)
            ?: throw KeyChainException("no key")
        return requests.map { r ->
            val input = r["input"] as ByteArray
            when (r["op"] as String) {
                "sign-rsa-pkcs1" -> sign("NONEwithRSA", key, input)
                "sign-ecdsa" -> sign("NONEwithECDSA", key, input)
                // Bad padding answers empty: the engine continues with
                // implicit rejection, so nothing tells bad padding apart
                // from a wrong key (N1).
                "decrypt-rsa-pkcs1" -> try {
                    Cipher.getInstance("RSA/ECB/PKCS1Padding").run {
                        init(Cipher.DECRYPT_MODE, key)
                        doFinal(input)
                    }
                } catch (e: BadPaddingException) {
                    ByteArray(0)
                }
                "decrypt-rsa-oaep-sha256" -> Cipher.getInstance("RSA/ECB/OAEPPadding").run {
                    init(
                        Cipher.DECRYPT_MODE,
                        key,
                        OAEPParameterSpec(
                            "SHA-256",
                            "MGF1",
                            MGF1ParameterSpec.SHA256,
                            PSource.PSpecified.DEFAULT,
                        ),
                    )
                    doFinal(input)
                }
                "ecdh" -> agree(a, alias, key, input)
                else -> throw IllegalArgumentException("op")
            }
        }
    }

    private fun sign(algorithm: String, key: PrivateKey, input: ByteArray): ByteArray =
        Signature.getInstance(algorithm).run {
            initSign(key)
            update(input)
            sign()
        }

    /** ECDH with the peer's uncompressed point on the certificate's curve. */
    private fun agree(a: Activity, alias: String, key: PrivateKey, point: ByteArray): ByteArray {
        val leaf = KeyChain.getCertificateChain(a, alias)?.firstOrNull()
            ?: throw KeyChainException("no certificate")
        val params = (leaf.publicKey as ECPublicKey).params
        val size = (point.size - 1) / 2
        require(point.isNotEmpty() && point[0] == 4.toByte() && size > 0) { "point" }
        val peer = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(
                ECPoint(
                    BigInteger(1, point.copyOfRange(1, 1 + size)),
                    BigInteger(1, point.copyOfRange(1 + size, point.size)),
                ),
                params,
            ),
        )
        return KeyAgreement.getInstance("ECDH").run {
            init(key)
            doPhase(peer, true)
            generateSecret()
        }
    }

    /** Tells Dart when KeyChain entries or grants change. */
    private fun watch(a: Activity) {
        if (receiver != null) return
        val r = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                channel?.invokeMethod("changed", null)
            }
        }
        val filter = IntentFilter().apply {
            addAction(KeyChain.ACTION_KEYCHAIN_CHANGED)
            addAction(KeyChain.ACTION_KEY_ACCESS_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            a.registerReceiver(r, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            a.registerReceiver(r, filter)
        }
        receiver = r
    }

    /** KeyChain calls must not run on the main thread. */
    private fun <T> background(result: MethodChannel.Result, work: () -> T) {
        Thread {
            try {
                val value = work()
                main.post { result.success(value) }
            } catch (e: KeyChainException) {
                main.post { result.error("unavailable", null, null) }
            } catch (e: InterruptedException) {
                main.post { result.error("unavailable", null, null) }
            } catch (e: Throwable) {
                // The class name only: messages may quote key material.
                main.post { result.error("failed", e.javaClass.simpleName, null) }
            }
        }.start()
    }

    companion object {
        const val CHANNEL = "ai.scomm.crypto/android_keychain"
    }
}
