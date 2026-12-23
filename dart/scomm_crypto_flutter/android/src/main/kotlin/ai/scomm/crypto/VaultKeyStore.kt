package ai.scomm.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Wraps the device key of a vault with a Keystore key that never leaves the
 * Keystore. Called only from the native library (`native/keystore.c` in
 * scomm-vault), which stores nothing itself: the wrapped key goes back to the
 * application with the vault.
 *
 * An empty answer means that the Keystore no longer has the key; an exception
 * means that it cannot be used now.
 */
internal object VaultKeyStore {
    private const val PROVIDER = "AndroidKeyStore"
    private const val PREFIX = "ai.scomm.vault."
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_LENGTH = 12
    private const val TAG_BITS = 128

    private val lost = ByteArray(0)

    @JvmStatic
    fun wrap(id: String, key: ByteArray): ByteArray {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(
            KeyGenParameterSpec.Builder(
                PREFIX + id,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build(),
        )
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey())
        cipher.updateAAD(id.toByteArray())
        val sealed = cipher.doFinal(key)
        check(cipher.iv.size == IV_LENGTH)
        return cipher.iv + sealed
    }

    @JvmStatic
    fun unwrap(id: String, wrapped: ByteArray): ByteArray {
        val key = keyStore().getKey(PREFIX + id, null) as SecretKey? ?: return lost
        if (wrapped.size <= IV_LENGTH) return lost
        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LENGTH))
            cipher.updateAAD(id.toByteArray())
            cipher.doFinal(wrapped, IV_LENGTH, wrapped.size - IV_LENGTH)
        } catch (_: KeyPermanentlyInvalidatedException) {
            lost
        } catch (_: AEADBadTagException) {
            lost
        }
    }

    @JvmStatic
    fun forget(id: String): Boolean {
        keyStore().deleteEntry(PREFIX + id)
        return true
    }

    @JvmStatic
    fun forgetAll(): Boolean {
        val store = keyStore()
        store.aliases().toList().filter { it.startsWith(PREFIX) }.forEach(store::deleteEntry)
        return true
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
}
