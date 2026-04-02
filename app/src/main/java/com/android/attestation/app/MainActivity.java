/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.attestation.app;

import static java.nio.charset.StandardCharsets.UTF_8;

import android.content.res.AssetFileDescriptor;
import android.content.res.ColorStateList;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import com.android.keyattestation.verifier.AuthorizationList;
import com.android.keyattestation.verifier.GoogleTrustAnchors;
import com.android.keyattestation.verifier.KeyDescription;
import com.android.keyattestation.verifier.RootOfTrust;
import com.android.keyattestation.verifier.VerificationResult;
import com.android.keyattestation.verifier.Verifier;
import com.android.keyattestation.verifier.X509CertificateExtKt;
import com.android.keyattestation.verifier.challengecheckers.ChallengeMatcher;
import com.android.keyattestation.verifier.provider.KeyAttestationCertPath;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.common.io.BaseEncoding;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

/// Main activity for the Attestation Verifier app.
public class MainActivity extends AppCompatActivity {
  private static final String TAG = "MainActivity";
  private static final String KEY_ALIAS = "attestation_key";
  private Button attestButton;
  private Button exportButton;
  private AttestationUiManager uiManager;

  private LinearLayout attestationContainer;
  private LinearLayout keymasterContainer;
  private LinearLayout authListContainer;

  private View attestationCard;
  private View keymasterCard;
  private View authListCard;

  private boolean showAllDetails = false;
  private boolean attestDeviceProps = true;
  private boolean useStrongbox = false;

  private ExecutorService executorService;
  private Handler handler;
  private List<X509Certificate> certChain;
  private ActivityResultLauncher<String> exportCertChainLauncher;

  private volatile int currentTaskId = 0;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    setContentView(R.layout.activity_main);
    uiManager = new AttestationUiManager(this);
    uiManager.setupActionBar();

    attestButton = findViewById(R.id.attest_button);
    exportButton = findViewById(R.id.export_button);

    attestationContainer = findViewById(R.id.attestation_container);
    keymasterContainer = findViewById(R.id.keymaster_container);
    authListContainer = findViewById(R.id.auth_list_container);

    attestationCard = findViewById(R.id.attestation_card);
    keymasterCard = findViewById(R.id.keymaster_card);
    authListCard = findViewById(R.id.auth_list_card);
    SwitchMaterial idToggle = findViewById(R.id.toggle_id_attestation);
    idToggle.setChecked(attestDeviceProps);

    idToggle.setOnCheckedChangeListener(
        (buttonView, isChecked) -> {
          attestDeviceProps = isChecked;
          resetAndAttest();
        });

    executorService = createExecutorService();
    handler = new Handler(Looper.getMainLooper());

    attestButton.setOnClickListener(unused -> resetAndAttest());

    exportCertChainLauncher =
        registerForActivityResult(
            new ActivityResultContracts.CreateDocument("application/x-pem-file"),
            this::exportCertChain);

    exportButton.setOnClickListener(unused -> showExportInstructions());
  }

  @Override
  protected void onDestroy() {
    super.onDestroy();
    currentTaskId++;
    if (handler != null) {
      handler.removeCallbacksAndMessages(null);
    }
    if (executorService != null) {
      executorService.shutdownNow();
    }
  }

  protected ExecutorService createExecutorService() {
    return Executors.newSingleThreadExecutor();
  }

  private boolean isTaskActive(int taskId) {
    return taskId == currentTaskId && !isFinishing() && !isDestroyed();
  }

  private void postIfTaskActive(int taskId, Runnable action) {
    handler.post(() -> {
      if (isTaskActive(taskId)) {
        action.run();
      }
    });
  }

  private void resetAndAttest() {
    currentTaskId++;
    final int taskId = currentTaskId;

    attestationContainer.removeAllViews();
    keymasterContainer.removeAllViews();
    authListContainer.removeAllViews();

    attestationCard.setVisibility(View.GONE);
    keymasterCard.setVisibility(View.GONE);
    authListCard.setVisibility(View.GONE);

    exportButton.setEnabled(false);
    certChain = null;
    invalidateOptionsMenu();

    View summaryCard = findViewById(R.id.summary_card);
    if (summaryCard != null) {
      summaryCard.setVisibility(View.GONE);
    }
    View bootloaderBanner = findViewById(R.id.bootloader_banner);
    if (bootloaderBanner != null) {
      bootloaderBanner.setVisibility(View.GONE);
    }

    executorService.execute(
        () -> {
      if (taskId != currentTaskId || !runPreChecks(taskId)) {
        return;
      }
      try {
        generateAndVerifyAttestation(taskId);
      } catch (Exception e) {
        Log.e(TAG, "Attestation failed", e);
        postIfTaskActive(
            taskId,
            () ->
                addAttestationRow(
                    attestationContainer,
                    AttestationUiManager.AttestationParameter.ERROR,
                    e.getMessage(),
                    null));
      }
    });
  }

  @Override
  public boolean onCreateOptionsMenu(Menu menu) {
    getMenuInflater().inflate(R.menu.main_menu, menu);
    return true;
  }

  @Override
  public boolean onPrepareOptionsMenu(Menu menu) {
    MenuItem strongboxItem = menu.findItem(R.id.menu_use_strongbox);
    if (strongboxItem != null) {
      strongboxItem.setChecked(useStrongbox);
    }
    MenuItem showAllItem = menu.findItem(R.id.menu_show_all);
    if (showAllItem != null) {
      showAllItem.setChecked(showAllDetails);
    }
    MenuItem saveItem = menu.findItem(R.id.menu_save_to_file);
    if (saveItem != null) {
      saveItem.setEnabled(certChain != null && !certChain.isEmpty());
    }
    return super.onPrepareOptionsMenu(menu);
  }

  @Override
  public boolean onOptionsItemSelected(MenuItem item) {
    int id = item.getItemId();
    if (id == R.id.menu_use_strongbox) {
      item.setChecked(!item.isChecked());
      this.useStrongbox = item.isChecked();
      return true;
    } else if (id == R.id.menu_show_all) {
      item.setChecked(!item.isChecked());
      showAllDetails = item.isChecked();
      resetAndAttest();
      return true;
    } else if (id == R.id.menu_save_to_file) {
      showExportInstructions();
      return true;
    } else if (id == R.id.menu_about) {
      uiManager.showAboutDialog();
      return true;
    }
    return super.onOptionsItemSelected(item);
  }

  private void exportCertChain(Uri uri) {
    if (uri == null || certChain == null || certChain.isEmpty()) {
      return;
    }
      try (AssetFileDescriptor fd = getContentResolver().openAssetFileDescriptor(uri, "wt")) {
      if (fd == null) {
        Log.e(TAG, "Export failed: null AssetFileDescriptor");
        return;
      }
      try (OutputStream out = fd.createOutputStream()) {
        for (X509Certificate cert : certChain) {
          out.write("-----BEGIN CERTIFICATE-----\n".getBytes(UTF_8));
          out.write(
              Base64.getEncoder()
                  .encodeToString(cert.getEncoded())
                  .replaceAll("(.{64})", "$1\n")
                  .getBytes(UTF_8));
          out.write("\n-----END CERTIFICATE-----\n".getBytes(UTF_8));
        }
      }
    } catch (Exception e) {
      Log.e(TAG, "Export failed", e);
    }
  }

  private void addAttestationRow(
      ViewGroup container,
      AttestationUiManager.AttestationParameter parameter,
      Object value,
      AttestationUiManager.EnforcementType enforcement) {
    String name = getString(parameter.getLabelResId());
    if (value == null || String.valueOf(value).trim().isEmpty()) {
      return;
    }

    Runnable addRow =
        () -> {
          if (isFinishing() || isDestroyed()) {
            return;
          }
          View itemView = getLayoutInflater().inflate(R.layout.attestation_item, container, false);
          TextView titleView = itemView.findViewById(R.id.item_title);
          TextView summaryView = itemView.findViewById(R.id.item_summary);
          TextView enforcementView = itemView.findViewById(R.id.item_enforcement);

          titleView.setText(name);
          summaryView.setText(String.valueOf(value));
          AttestationUiManager.EnforcementType type =
              (enforcement != null) ? enforcement : AttestationUiManager.EnforcementType.NONE;
          enforcementView.setText(type.getLabel());

          int colorRes =
              switch (type) {
                case TEE, HARDWARE -> R.color.success;
                case SOFTWARE -> R.color.warning;
                case NONE -> 0;
              };

          if (colorRes != 0) {
            enforcementView.setCompoundDrawablesWithIntrinsicBounds(0, 0, R.drawable.ic_shield, 0);
            enforcementView.setCompoundDrawableTintList(
                ColorStateList.valueOf(ContextCompat.getColor(this, colorRes)));
          } else {
            enforcementView.setCompoundDrawablesWithIntrinsicBounds(0, 0, 0, 0);
          }

          itemView.setOnClickListener(v ->
              uiManager.showParameterDetailDialog(
                  name, uiManager.getParameterDescription(parameter, enforcement)));

          container.addView(itemView);
          if (container.getParent() instanceof View) {
            ((View) container.getParent()).setVisibility(View.VISIBLE);
          }
        };

    if (Looper.myLooper() == Looper.getMainLooper()) {
      addRow.run();
    } else {
      handler.post(addRow);
    }
  }

  private String mapPurposeToString(BigInteger p) {
    return switch (p.intValue()) {
      case 0 -> getString(R.string.purpose_encrypt);
      case 1 -> getString(R.string.purpose_decrypt);
      case 2 -> getString(R.string.purpose_sign);
      case 3 -> getString(R.string.purpose_verify);
      case 7 -> getString(R.string.purpose_attest);
      default -> getString(R.string.purpose_unknown, p.toString());
    };
  }

  private String mapAuthTypeToString(int val) {
    if (val == 0) {
      return getString(R.string.auth_type_none);
    }
    List<String> authTypes = new ArrayList<>();
    if ((val & 1) != 0) {
      authTypes.add(getString(R.string.auth_type_password));
    }
    if ((val & 2) != 0) {
      authTypes.add(getString(R.string.auth_type_biometric));
    }
    if (authTypes.isEmpty()) {
      return getString(R.string.auth_type_none);
    }
    return String.join(", ", authTypes);
  }

  private void showExportInstructions() {
    if (certChain == null || certChain.isEmpty()) {
      return;
    }
    handler.post(() -> {
      if (isFinishing() || isDestroyed()) {
        return;
      }
      new MaterialAlertDialogBuilder(this)
          .setTitle(getString(R.string.export_certificate_chain_title))
          .setMessage(getString(R.string.export_certificate_chain_dialog_message))
          .setPositiveButton(
              "Continue",
              (dialog, which) -> exportCertChainLauncher.launch("attestation_certs.pem"))
          .setNegativeButton("Cancel", null)
          .show();
    });
  }

  private boolean runPreChecks(int taskId) {
    if (!AttestationUtils.isNetworkAvailable(this)) {
      postIfTaskActive(
          taskId,
          () ->
              AttestationUtils.showAlertDialog(
                  this,
                  getString(R.string.network_error_alert_dialog_title),
                  getString(R.string.network_error_alert_dialog_msg),
                  getString(R.string.ok)));
      return false;
    }

    return true;
  }

  private void handleAttestationError(int taskId, Exception e) {
    if (AttestationUtils.isCannotAttestIdsError(e)) {
      postIfTaskActive(
          taskId,
          () -> {
            String message = getString(R.string.cannot_attest_ids_alert_dialog_msg);
            if (attestDeviceProps) {
              message += getString(R.string.cannot_attest_ids_tip);
            }
            AttestationUtils.showAlertDialog(
                this,
                getString(R.string.cannot_attest_ids_alert_dialog_title),
                message,
                getString(R.string.ok));
          });
    } else if (AttestationUtils.isNetworkError(e)) {
      postIfTaskActive(
          taskId,
          () ->
              AttestationUtils.showAlertDialog(
                  this,
                  getString(R.string.network_error_alert_dialog_title),
                  getString(R.string.network_error_alert_dialog_msg),
                  getString(R.string.ok)));
    } else {
      postIfTaskActive(
          taskId,
          () ->
              AttestationUtils.showAlertDialog(
                  this,
                  getString(R.string.unexpected_error_alert_dialog_title),
                  getString(R.string.unexpected_error_alert_dialog_msg),
                  getString(R.string.ok)));
    }
  }

  KeyGenParameterSpec buildKeyGenParameterSpec(byte[] challenge) {
    return new KeyGenParameterSpec.Builder(
            KEY_ALIAS, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challenge)
        .setDevicePropertiesAttestationIncluded(attestDeviceProps)
        .setIsStrongBoxBacked(useStrongbox)
        .build();
  }

  private void generateAndVerifyAttestation(int taskId)
      throws GeneralSecurityException, IOException {

    // Generate a new key pair in the Android Keystore.
    KeyPairGenerator keyPairGenerator =
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
    // The attestation challenge is a random nonce that is used to prevent replay attacks.
    byte[] challenge = UUID.randomUUID().toString().getBytes(UTF_8);
    KeyGenParameterSpec spec = buildKeyGenParameterSpec(challenge);

    try {
      keyPairGenerator.initialize(spec);
      keyPairGenerator.generateKeyPair();
    } catch (Exception e) {
      handleAttestationError(taskId, e);
      return;
    }

    KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
    keyStore.load(null);
    Certificate[] certs = keyStore.getCertificateChain(KEY_ALIAS);
    List<X509Certificate> generatedCertChain =
        certs == null
            ? Collections.emptyList()
            : Arrays.stream(certs).map(c -> (X509Certificate) c).collect(Collectors.toList());

    // TODO: Wire in getGoogleRevocationStatusFromWeb() instead of Collections::emptySet so
    // certificate revocation status is checked.
    Verifier verifier =
        new Verifier(GoogleTrustAnchors.INSTANCE, Collections::emptySet, Instant::now);
    VerificationResult result =
        verifier.verify(generatedCertChain, new ChallengeMatcher(challenge));
    boolean isVerified = result instanceof VerificationResult.Success;

    KeyDescription parsedExt = null;
    if (!generatedCertChain.isEmpty()) {
      try {
        KeyAttestationCertPath certPath = new KeyAttestationCertPath(generatedCertChain);
        parsedExt = X509CertificateExtKt.keyDescription(certPath.leafCert());
      } catch (Exception e) {
        Log.w(TAG, "Failed to parse key attestation extension", e);
      }
    }
    final KeyDescription ext = parsedExt;

    postIfTaskActive(
        taskId,
        () -> {
          this.certChain = generatedCertChain;
          exportButton.setEnabled(!generatedCertChain.isEmpty());
          invalidateOptionsMenu();

          com.android.keyattestation.verifier.VerifiedBootState bootState =
              result instanceof VerificationResult.Success success
                  ? success.getVerifiedBootState()
                  : null;
          boolean isTrustedDevice =
              result instanceof VerificationResult.Success success && success.getDeviceLocked();
          uiManager.updateSummaryStatus(isTrustedDevice, bootState);
          String resultName = isVerified ? "Success" : result.getClass().getSimpleName();

          addAttestationRow(
              attestationContainer,
              AttestationUiManager.AttestationParameter.VERIFICATION_RESULT,
              resultName,
              isVerified
                  ? AttestationUiManager.EnforcementType.TEE
                  : AttestationUiManager.EnforcementType.SOFTWARE);

          populateKeyDescriptionRows(ext, isVerified);
        });
  }

  void populateKeyDescriptionRows(KeyDescription ext, boolean isVerified) {
    if (ext == null) {
      return;
    }

    AttestationUiManager.EnforcementType teeEnforcement =
        isVerified
            ? AttestationUiManager.EnforcementType.TEE
            : AttestationUiManager.EnforcementType.NONE;
    AttestationUiManager.EnforcementType hardwareEnforcement =
        isVerified
            ? AttestationUiManager.EnforcementType.HARDWARE
            : AttestationUiManager.EnforcementType.NONE;

    addAttestationRow(
        attestationContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_CHALLENGE,
        uiManager.formatChallenge(ext.getAttestationChallenge()),
        AttestationUiManager.EnforcementType.NONE);
    addAttestationRow(
        attestationContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_SECURITY_LEVEL,
        ext.getAttestationSecurityLevel().name(),
        teeEnforcement);
    addAttestationRow(
        keymasterContainer,
        AttestationUiManager.AttestationParameter.KEYMASTER_VERSION,
        ext.getKeyMintVersion(),
        teeEnforcement);
    addAttestationRow(
        keymasterContainer,
        AttestationUiManager.AttestationParameter.KEYMASTER_SECURITY_LEVEL,
        ext.getKeyMintSecurityLevel().name(),
        teeEnforcement);
    AuthorizationList sw = ext.getSoftwareEnforced();
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.CREATION_DATE,
        uiManager.formatDate(sw.getCreationDateTime()),
        AttestationUiManager.EnforcementType.SOFTWARE);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.APPLICATION_ID,
        uiManager.formatAppId(sw.getAttestationApplicationId()),
        AttestationUiManager.EnforcementType.SOFTWARE);

    AuthorizationList hw = ext.getHardwareEnforced();
    if (hw.getPurposes() != null) {
      String purposes =
          hw.getPurposes().stream().map(this::mapPurposeToString).collect(Collectors.joining(", "));
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ATTESTATION_PURPOSES,
          purposes,
          teeEnforcement);
    }

    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_ALGORITHMS,
        hw.getAlgorithms(),
        teeEnforcement);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_OS_VERSION,
        hw.getOsVersion(),
        teeEnforcement);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_OS_PATCH,
        uiManager.formatPatchLevel(hw.getOsPatchLevel()),
        teeEnforcement);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_ORIGIN,
        hw.getOrigin(),
        teeEnforcement);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_ID_BRAND,
        hw.getAttestationIdBrand(),
        teeEnforcement);
    addAttestationRow(
        authListContainer,
        AttestationUiManager.AttestationParameter.ATTESTATION_ID_DEVICE,
        hw.getAttestationIdDevice(),
        teeEnforcement);

    if (hw.getRootOfTrust() != null) {
      RootOfTrust rot = hw.getRootOfTrust();
      if (isVerified) {
        uiManager.updateBootloaderBanner(rot.getDeviceLocked());
      }
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ROT_STATE,
          rot.getVerifiedBootState().name(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ROT_LOCKED,
          rot.getDeviceLocked(),
          hardwareEnforcement);
    }

    if (showAllDetails) {
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ACTIVE_DATE,
          uiManager.formatDate(hw.getActiveDateTime()),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ORIGINATION_EXPIRE_DATE,
          uiManager.formatDate(hw.getOriginationExpireDateTime()),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.USAGE_EXPIRE_DATE,
          uiManager.formatDate(hw.getUsageExpireDateTime()),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.NO_AUTH_REQUIRED,
          hw.getNoAuthRequired(),
          teeEnforcement);
      int authTypeVal = (hw.getUserAuthType() != null) ? hw.getUserAuthType().intValue() : 0;
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.USER_AUTH_TYPE,
          mapAuthTypeToString(authTypeVal),
          teeEnforcement);

      if (hw.getAuthTimeout() != null) {
        int timeoutSeconds = hw.getAuthTimeout().intValue();
        String formattedTimeout =
            getResources()
                .getQuantityString(R.plurals.unit_seconds, timeoutSeconds, timeoutSeconds);
        addAttestationRow(
            authListContainer,
            AttestationUiManager.AttestationParameter.AUTH_TIMEOUT,
            formattedTimeout,
            teeEnforcement);
      }
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.TRUSTED_USER_PRESENCE_REQUIRED,
          hw.getTrustedUserPresenceRequired(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.UNLOCKED_DEVICE_REQUIRED,
          hw.getUnlockedDeviceRequired(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.VENDOR_PATCH_LEVEL,
          uiManager.formatPatchLevel(hw.getVendorPatchLevel()),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.BOOT_PATCH_LEVEL,
          uiManager.formatPatchLevel(hw.getBootPatchLevel()),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ATTESTATION_ID_MODEL,
          hw.getAttestationIdModel(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ATTESTATION_ID_SERIAL,
          hw.getAttestationIdSerial(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.ATTESTATION_ID_IMEI,
          hw.getAttestationIdImei(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.KEY_SIZE,
          hw.getKeySize(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.DIGESTS,
          hw.getDigests(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.EC_CURVE,
          hw.getEcCurve(),
          teeEnforcement);
      addAttestationRow(
          authListContainer,
          AttestationUiManager.AttestationParameter.RSA_PUBLIC_EXPONENT,
          hw.getRsaPublicExponent() != null ? hw.getRsaPublicExponent().toString() : "",
          teeEnforcement);

      if (hw.getModuleHash() != null && !hw.getModuleHash().isEmpty()) {
        String hash = BaseEncoding.base16().lowerCase().encode(hw.getModuleHash().toByteArray());
        addAttestationRow(
            authListContainer,
            AttestationUiManager.AttestationParameter.ATTESTATION_MODULE_HASH,
            hash,
            teeEnforcement);
      }
    }
  }
}
