package dev.wigar.vault;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

@CapacitorPlugin(name = "VaultNativeSecurity")
public class VaultNativeSecurityPlugin extends Plugin {

    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String PREFS_NAME = "vault_hw_store";
    private static final String KEY_ALIAS_PREFIX = "vault_hw_kek_";
    private static final String BLOB_PREFIX = "blob_";
    private static final String FAILS_PREFIX = "fails_";
    private static final int MAX_ATTEMPTS = 5;
    private static final int GCM_IV_LEN = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecureRandom secureRandom = new SecureRandom();

    private SharedPreferences prefs() {
        return getContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    private String aliasFor(String vaultId) {
        return KEY_ALIAS_PREFIX + vaultId;
    }

    private SecretKey getOrCreateHardwareKey(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        if (ks.containsAlias(alias)) {
            return (SecretKey) ks.getKey(alias, null);
        }

        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true);
                kg.init(builder.build());
                return kg.generateKey();
            } catch (StrongBoxUnavailableException ignored) {
                builder.setIsStrongBoxBacked(false);
            }
        }
        kg.init(builder.build());
        return kg.generateKey();
    }

    private void deleteHardwareState(String vaultId) {
        prefs().edit()
            .remove(BLOB_PREFIX + vaultId)
            .remove(FAILS_PREFIX + vaultId)
            .apply();
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            String alias = aliasFor(vaultId);
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
        } catch (Exception ignored) {
            // Best-effort cleanup.
        }
    }

    private byte[] packIvAndCt(byte[] iv, byte[] ct) {
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    private byte[] innerAad(String vaultId) {
        return ("v1:apk_pin:" + vaultId).getBytes(StandardCharsets.UTF_8);
    }

    @PluginMethod
    public void wrapMasterKeyWithHardware(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        String mkB64 = call.getString("mkBase64", "");
        String pinKekB64 = call.getString("pinKekBase64", "");
        if (vaultId.isEmpty() || mkB64.isEmpty() || pinKekB64.isEmpty()) {
            call.reject("Missing required arguments");
            return;
        }

        byte[] mk = null;
        byte[] pinKek = null;
        byte[] innerPacked = null;
        try {
            mk = Base64.decode(mkB64, Base64.DEFAULT);
            pinKek = Base64.decode(pinKekB64, Base64.DEFAULT);
            if (mk.length != 32 || pinKek.length != 32) {
                call.reject("Keys must be 32 bytes");
                return;
            }

            // Inner AES-256-GCM wrap using PIN-derived KEK
            byte[] innerIv = new byte[GCM_IV_LEN];
            secureRandom.nextBytes(innerIv);
            Cipher innerCipher = Cipher.getInstance("AES/GCM/NoPadding");
            innerCipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(pinKek, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, innerIv)
            );
            innerCipher.updateAAD(innerAad(vaultId));
            byte[] innerCt = innerCipher.doFinal(mk);
            innerPacked = packIvAndCt(innerIv, innerCt);

            // Outer AES-256-GCM wrap using non-exportable Android Keystore key (StrongBox/TEE)
            SecretKey hwKey = getOrCreateHardwareKey(aliasFor(vaultId));
            Cipher outerCipher = Cipher.getInstance("AES/GCM/NoPadding");
            outerCipher.init(Cipher.ENCRYPT_MODE, hwKey);
            byte[] outerIv = outerCipher.getIV();
            byte[] outerCt = outerCipher.doFinal(innerPacked);
            byte[] outerPacked = packIvAndCt(outerIv, outerCt);

            prefs().edit()
                .putString(BLOB_PREFIX + vaultId, Base64.encodeToString(outerPacked, Base64.NO_WRAP))
                .putInt(FAILS_PREFIX + vaultId, 0)
                .apply();
            call.resolve();
        } catch (Exception e) {
            call.reject("Hardware wrap failed: " + e.getMessage());
        } finally {
            if (mk != null) Arrays.fill(mk, (byte) 0);
            if (pinKek != null) Arrays.fill(pinKek, (byte) 0);
            if (innerPacked != null) Arrays.fill(innerPacked, (byte) 0);
        }
    }

    @PluginMethod
    public void unwrapMasterKeyWithHardware(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        String pinKekB64 = call.getString("pinKekBase64", "");
        if (vaultId.isEmpty() || pinKekB64.isEmpty()) {
            call.reject("Missing required arguments");
            return;
        }

        String stored = prefs().getString(BLOB_PREFIX + vaultId, null);
        if (stored == null) {
            call.reject("NO_HARDWARE_KEY");
            return;
        }

        byte[] pinKek = null;
        byte[] innerPacked = null;
        byte[] mk = null;
        try {
            pinKek = Base64.decode(pinKekB64, Base64.DEFAULT);
            byte[] outerPacked = Base64.decode(stored, Base64.NO_WRAP);
            if (outerPacked.length < GCM_IV_LEN + 16) {
                call.reject("CORRUPTED_BLOB");
                return;
            }
            byte[] outerIv = Arrays.copyOfRange(outerPacked, 0, GCM_IV_LEN);
            byte[] outerCt = Arrays.copyOfRange(outerPacked, GCM_IV_LEN, outerPacked.length);

            SecretKey hwKey = getOrCreateHardwareKey(aliasFor(vaultId));
            Cipher outerCipher = Cipher.getInstance("AES/GCM/NoPadding");
            outerCipher.init(Cipher.DECRYPT_MODE, hwKey, new GCMParameterSpec(GCM_TAG_BITS, outerIv));
            innerPacked = outerCipher.doFinal(outerCt);

            byte[] innerIv = Arrays.copyOfRange(innerPacked, 0, GCM_IV_LEN);
            byte[] innerCt = Arrays.copyOfRange(innerPacked, GCM_IV_LEN, innerPacked.length);
            Cipher innerCipher = Cipher.getInstance("AES/GCM/NoPadding");
            innerCipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(pinKek, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, innerIv)
            );
            innerCipher.updateAAD(innerAad(vaultId));
            mk = innerCipher.doFinal(innerCt);

            prefs().edit().putInt(FAILS_PREFIX + vaultId, 0).apply();
            JSObject ret = new JSObject();
            ret.put("mkBase64", Base64.encodeToString(mk, Base64.NO_WRAP));
            call.resolve(ret);
        } catch (AEADBadTagException badTag) {
            int fails = prefs().getInt(FAILS_PREFIX + vaultId, 0) + 1;
            if (fails >= MAX_ATTEMPTS) {
                deleteHardwareState(vaultId);
                call.reject("WIPED_MAX_ATTEMPTS");
            } else {
                prefs().edit().putInt(FAILS_PREFIX + vaultId, fails).apply();
                call.reject("INVALID_PIN");
            }
        } catch (Exception e) {
            call.reject("Hardware unwrap failed: " + e.getMessage());
        } finally {
            if (pinKek != null) Arrays.fill(pinKek, (byte) 0);
            if (innerPacked != null) Arrays.fill(innerPacked, (byte) 0);
            if (mk != null) Arrays.fill(mk, (byte) 0);
        }
    }

    @PluginMethod
    public void hasHardwareKey(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        boolean exists = !vaultId.isEmpty() && prefs().contains(BLOB_PREFIX + vaultId);
        JSObject ret = new JSObject();
        ret.put("exists", exists);
        call.resolve(ret);
    }

    @PluginMethod
    public void wipeHardwareKey(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        if (!vaultId.isEmpty()) {
            deleteHardwareState(vaultId);
        }
        call.resolve();
    }

    @PluginMethod
    public void copySensitive(PluginCall call) {
        String text = call.getString("text", "");
        ClipboardManager clipboard = (ClipboardManager) getContext().getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            call.reject("Clipboard unavailable");
            return;
        }
        ClipData clip = ClipData.newPlainText("Vault", text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        clipboard.setPrimaryClip(clip);
        call.resolve();
    }
}
