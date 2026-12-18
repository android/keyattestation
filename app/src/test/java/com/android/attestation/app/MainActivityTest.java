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

import static com.google.common.truth.Truth.assertThat;
import static java.nio.charset.StandardCharsets.UTF_8;

import android.security.keystore.KeyGenParameterSpec;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import com.google.android.material.switchmaterial.SwitchMaterial;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.shadows.ShadowLooper;

/** Minimal tests for {@link MainActivity}. */
@RunWith(AndroidJUnit4.class)
public final class MainActivityTest {

  private static final byte[] testChallenge = "test-challenge".getBytes(UTF_8);

  private ActivityController<TestMainActivity> controller;
  private TestMainActivity activity;
  private Button attestButton;
  private Button exportButton;
  private SwitchMaterial idToggle;

  @Before
  public void setUp() {
    controller = Robolectric.buildActivity(TestMainActivity.class);
    controller.get().setTheme(R.style.AppTheme);
    activity = controller.setup().get();
    attestButton = activity.findViewById(R.id.attest_button);
    exportButton = activity.findViewById(R.id.export_button);
    idToggle = activity.findViewById(R.id.toggle_id_attestation);
  }

  @After
  public void tearDown() {
    if (controller != null) {
      controller.destroy();
    }
  }

  @Test
  public void mainActivity_startsWithDefaultControls() {
    ActivityController<MainActivity> mainController = Robolectric.buildActivity(MainActivity.class);
    mainController.get().setTheme(R.style.AppTheme);
    MainActivity mainActivity = mainController.setup().get();
    try {
      assertThat(mainActivity).isNotNull();
      assertThat(mainActivity.findViewById(R.id.attest_button).getVisibility())
          .isEqualTo(View.VISIBLE);
      assertThat(mainActivity.findViewById(R.id.export_button).isEnabled()).isFalse();
    } finally {
      mainController.destroy();
    }
  }

  @Test
  public void idAttestationToggle_defaultsToCheckedAndEnablesDeviceProperties() {
    assertThat(attestButton.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(idToggle.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(idToggle.isChecked()).isTrue();

    KeyGenParameterSpec spec = activity.buildKeyGenParameterSpec(testChallenge);
    assertThat(spec.isDevicePropertiesAttestationIncluded()).isTrue();
  }

  @Test
  public void idAttestationToggle_togglingOff_updatesSpecAndResetsUi() {
    View summaryCard = activity.findViewById(R.id.summary_card);
    View bootloaderBanner = activity.findViewById(R.id.bootloader_banner);
    View attestationCard = activity.findViewById(R.id.attestation_card);
    View keymasterCard = activity.findViewById(R.id.keymaster_card);
    View authListCard = activity.findViewById(R.id.auth_list_card);
    LinearLayout attestationContainer = activity.findViewById(R.id.attestation_container);

    summaryCard.setVisibility(View.VISIBLE);
    bootloaderBanner.setVisibility(View.VISIBLE);
    attestationCard.setVisibility(View.VISIBLE);
    keymasterCard.setVisibility(View.VISIBLE);
    authListCard.setVisibility(View.VISIBLE);
    attestationContainer.addView(new TextView(activity));
    exportButton.setEnabled(true);

    idToggle.performClick();

    assertThat(idToggle.isChecked()).isFalse();
    assertThat(
            activity
                .buildKeyGenParameterSpec(testChallenge)
                .isDevicePropertiesAttestationIncluded())
        .isFalse();
    assertThat(summaryCard.getVisibility()).isEqualTo(View.GONE);
    assertThat(bootloaderBanner.getVisibility()).isEqualTo(View.GONE);
    assertThat(attestationCard.getVisibility()).isEqualTo(View.GONE);
    assertThat(keymasterCard.getVisibility()).isEqualTo(View.GONE);
    assertThat(authListCard.getVisibility()).isEqualTo(View.GONE);
    assertThat(attestationContainer.getChildCount()).isEqualTo(0);
    assertThat(exportButton.isEnabled()).isFalse();
    assertThat(activity.submittedTaskCount()).isEqualTo(1);
  }

  @Test
  public void idAttestationToggle_togglingOffThenOn_restoresDevicePropertiesAttestation() {
    idToggle.performClick();
    assertThat(idToggle.isChecked()).isFalse();
    assertThat(
            activity
                .buildKeyGenParameterSpec(testChallenge)
                .isDevicePropertiesAttestationIncluded())
        .isFalse();

    idToggle.performClick();

    assertThat(idToggle.isChecked()).isTrue();
    assertThat(
            activity
                .buildKeyGenParameterSpec(testChallenge)
                .isDevicePropertiesAttestationIncluded())
        .isTrue();
    assertThat(activity.submittedTaskCount()).isEqualTo(2);
  }

  @Test
  public void populateKeyDescriptionRows_nullKeyDescription_doesNotThrowOrAddRows() {
    LinearLayout attestationContainer = activity.findViewById(R.id.attestation_container);
    LinearLayout keymasterContainer = activity.findViewById(R.id.keymaster_container);
    LinearLayout authListContainer = activity.findViewById(R.id.auth_list_container);

    activity.populateKeyDescriptionRows(/* ext= */ null, /* isVerified= */ false);
    ShadowLooper.idleMainLooper();

    assertThat(attestationContainer.getChildCount()).isEqualTo(0);
    assertThat(keymasterContainer.getChildCount()).isEqualTo(0);
    assertThat(authListContainer.getChildCount()).isEqualTo(0);
    assertThat(activity.findViewById(R.id.attestation_card).getVisibility()).isEqualTo(View.GONE);
    assertThat(activity.findViewById(R.id.keymaster_card).getVisibility()).isEqualTo(View.GONE);
    assertThat(activity.findViewById(R.id.auth_list_card).getVisibility()).isEqualTo(View.GONE);
    assertThat(activity.findViewById(R.id.bootloader_banner).getVisibility()).isEqualTo(View.GONE);
  }

  /** Subclass of {@link MainActivity} that captures background tasks without spawning threads. */
  public static final class TestMainActivity extends MainActivity {
    private final RecordingExecutorService recordingExecutor = new RecordingExecutorService();

    @Override
    protected ExecutorService createExecutorService() {
      return recordingExecutor;
    }

    int submittedTaskCount() {
      return recordingExecutor.submittedTasks.size();
    }
  }

  private static final class RecordingExecutorService extends AbstractExecutorService {
    private final List<Runnable> submittedTasks = new ArrayList<>();
    private boolean shutdown;

    @Override
    public void execute(Runnable command) {
      submittedTasks.add(command);
    }

    @Override
    public void shutdown() {
      shutdown = true;
    }

    @Override
    public List<Runnable> shutdownNow() {
      shutdown = true;
      return Collections.emptyList();
    }

    @Override
    public boolean isShutdown() {
      return shutdown;
    }

    @Override
    public boolean isTerminated() {
      return shutdown;
    }

    @Override
    public boolean awaitTermination(long timeout, TimeUnit unit) {
      return shutdown;
    }
  }
}
