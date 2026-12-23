package dev.wigar.vault;

import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import android.util.Base64;
import androidx.annotation.NonNull;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.Executor;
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
    private static final String BIO_KEY_ALIAS_PREFIX = "vault_bio_kek_";
    private static final String BIO_BLOB_PREFIX = "bio_blob_";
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

    private String bioAliasFor(String vaultId) {
        return BIO_KEY_ALIAS_PREFIX + vaultId;
    }

    private byte[] bioAad(String vaultId) {
        return ("v1:apk_bio:" + vaultId).getBytes(StandardCharsets.UTF_8);
    }

    private boolean isBiometricStrongAvailable() {
        int res = BiometricManager.from(getContext()).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        );
        return res == BiometricManager.BIOMETRIC_SUCCESS;
    }

    private boolean hasKeystoreAlias(String alias) {
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            return ks.containsAlias(alias);
        } catch (Exception ignored) {
            return false;
        }
    }

    private SecretKey createBiometricHardwareKey(String alias) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1);
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true);
                kg.init(builder.build());
                return kg.generateKey();
            } catch (ProviderException ignored) {
                builder.setIsStrongBoxBacked(false);
            }
        }
        kg.init(builder.build());
        return kg.generateKey();
    }

    private void deleteBiometricState(String vaultId) {
        prefs().edit().remove(BIO_BLOB_PREFIX + vaultId).apply();
        try {
            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            String alias = bioAliasFor(vaultId);
            if (ks.containsAlias(alias)) {
                ks.deleteEntry(alias);
            }
        } catch (Exception ignored) {
            // Best-effort cleanup.
        }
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
        deleteBiometricState(vaultId);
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
    public void getBiometricStatus(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        boolean available = isBiometricStrongAvailable();
        boolean enrolled = available
            && !vaultId.isEmpty()
            && prefs().contains(BIO_BLOB_PREFIX + vaultId)
            && hasKeystoreAlias(bioAliasFor(vaultId));
        JSObject ret = new JSObject();
        ret.put("available", available);
        ret.put("enrolled", enrolled);
        call.resolve(ret);
    }

    @PluginMethod
    public void enrollBiometricKey(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        String mkB64 = call.getString("mkBase64", "");
        if (vaultId.isEmpty() || mkB64.isEmpty()) {
            call.reject("Missing required arguments");
            return;
        }
        if (!isBiometricStrongAvailable()) {
            call.reject("BIOMETRIC_UNAVAILABLE");
            return;
        }
        FragmentActivity activity = getActivity();
        if (activity == null) {
            call.reject("Activity unavailable");
            return;
        }

        final byte[] mk;
        try {
            mk = Base64.decode(mkB64, Base64.DEFAULT);
            if (mk.length != 32) {
                Arrays.fill(mk, (byte) 0);
                call.reject("Master key must be 32 bytes");
                return;
            }
        } catch (Exception e) {
            call.reject("Invalid master key encoding");
            return;
        }

        final Cipher cipher;
        try {
            deleteBiometricState(vaultId);
            SecretKey bioKey = createBiometricHardwareKey(bioAliasFor(vaultId));
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, bioKey);
        } catch (Exception e) {
            deleteBiometricState(vaultId);
            Arrays.fill(mk, (byte) 0);
            call.reject("Biometric key setup failed: " + e.getMessage());
            return;
        }

        final Executor executor = ContextCompat.getMainExecutor(getContext());
        activity.runOnUiThread(() -> {
            BiometricPrompt prompt = new BiometricPrompt(
                activity,
                executor,
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                        try {
                            BiometricPrompt.CryptoObject cryptoObj = result.getCryptoObject();
                            if (cryptoObj == null || cryptoObj.getCipher() == null) {
                                deleteBiometricState(vaultId);
                                call.reject("Biometric cipher unavailable");
                                return;
                            }
                            Cipher authed = cryptoObj.getCipher();
                            authed.updateAAD(bioAad(vaultId));
                            byte[] iv = authed.getIV();
                            byte[] ct = authed.doFinal(mk);
                            byte[] packed = packIvAndCt(iv, ct);
                            prefs().edit()
                                .putString(BIO_BLOB_PREFIX + vaultId, Base64.encodeToString(packed, Base64.NO_WRAP))
                                .apply();
                            call.resolve();
                        } catch (Exception e) {
                            deleteBiometricState(vaultId);
                            call.reject("Biometric wrap failed: " + e.getMessage());
                        } finally {
                            Arrays.fill(mk, (byte) 0);
                        }
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                        deleteBiometricState(vaultId);
                        Arrays.fill(mk, (byte) 0);
                        if (
                            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                            || errorCode == BiometricPrompt.ERROR_USER_CANCELED
                            || errorCode == BiometricPrompt.ERROR_CANCELED
                        ) {
                            call.reject("BIOMETRIC_CANCELLED");
                        } else {
                            call.reject("BIOMETRIC_ERROR: " + errString);
                        }
                    }
                }
            );

            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("Enable Biometric Unlock")
                .setSubtitle("Use your fingerprint to unlock Vault")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build();

            try {
                prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
            } catch (Exception e) {
                deleteBiometricState(vaultId);
                Arrays.fill(mk, (byte) 0);
                call.reject("Biometric prompt failed: " + e.getMessage());
            }
        });
    }

    @PluginMethod
    public void unlockWithBiometric(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        if (vaultId.isEmpty()) {
            call.reject("Missing vaultId");
            return;
        }
        String stored = prefs().getString(BIO_BLOB_PREFIX + vaultId, null);
        if (stored == null) {
            call.reject("NO_BIOMETRIC_KEY");
            return;
        }
        FragmentActivity activity = getActivity();
        if (activity == null) {
            call.reject("Activity unavailable");
            return;
        }

        final byte[] ct;
        final Cipher cipher;
        try {
            byte[] packed = Base64.decode(stored, Base64.NO_WRAP);
            if (packed.length < GCM_IV_LEN + 16) {
                deleteBiometricState(vaultId);
                call.reject("CORRUPTED_BIOMETRIC_BLOB");
                return;
            }
            byte[] iv = Arrays.copyOfRange(packed, 0, GCM_IV_LEN);
            ct = Arrays.copyOfRange(packed, GCM_IV_LEN, packed.length);

            KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
            ks.load(null);
            SecretKey bioKey = (SecretKey) ks.getKey(bioAliasFor(vaultId), null);
            if (bioKey == null) {
                deleteBiometricState(vaultId);
                call.reject("NO_BIOMETRIC_KEY");
                return;
            }

            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, bioKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
        } catch (KeyPermanentlyInvalidatedException e) {
            deleteBiometricState(vaultId);
            call.reject("BIOMETRIC_INVALIDATED");
            return;
        } catch (Exception e) {
            call.reject("Biometric init failed: " + e.getMessage());
            return;
        }

        final Executor executor = ContextCompat.getMainExecutor(getContext());
        activity.runOnUiThread(() -> {
            BiometricPrompt prompt = new BiometricPrompt(
                activity,
                executor,
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(@NonNull BiometricPrompt.AuthenticationResult result) {
                        byte[] mk = null;
                        try {
                            BiometricPrompt.CryptoObject cryptoObj = result.getCryptoObject();
                            if (cryptoObj == null || cryptoObj.getCipher() == null) {
                                call.reject("Biometric cipher unavailable");
                                return;
                            }
                            Cipher authed = cryptoObj.getCipher();
                            authed.updateAAD(bioAad(vaultId));
                            mk = authed.doFinal(ct);
                            JSObject ret = new JSObject();
                            ret.put("mkBase64", Base64.encodeToString(mk, Base64.NO_WRAP));
                            call.resolve(ret);
                        } catch (Exception e) {
                            call.reject("Biometric unwrap failed: " + e.getMessage());
                        } finally {
                            if (mk != null) Arrays.fill(mk, (byte) 0);
                        }
                    }

                    @Override
                    public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
                        if (
                            errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                            || errorCode == BiometricPrompt.ERROR_USER_CANCELED
                            || errorCode == BiometricPrompt.ERROR_CANCELED
                        ) {
                            call.reject("BIOMETRIC_CANCELLED");
                        } else {
                            call.reject("BIOMETRIC_ERROR: " + errString);
                        }
                    }
                }
            );

            BiometricPrompt.PromptInfo info = new BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock Vault")
                .setSubtitle("Use your fingerprint to unlock")
                .setNegativeButtonText("Use PIN")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build();

            try {
                prompt.authenticate(info, new BiometricPrompt.CryptoObject(cipher));
            } catch (Exception e) {
                call.reject("Biometric prompt failed: " + e.getMessage());
            }
        });
    }

    @PluginMethod
    public void wipeBiometricKey(PluginCall call) {
        String vaultId = call.getString("vaultId", "");
        if (!vaultId.isEmpty()) {
            deleteBiometricState(vaultId);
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
        boolean systemToastShown = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU;
        if (systemToastShown) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        clipboard.setPrimaryClip(clip);
        JSObject ret = new JSObject();
        ret.put("systemToastShown", systemToastShown);
        call.resolve(ret);
    }
}
