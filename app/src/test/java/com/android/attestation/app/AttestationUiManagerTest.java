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

import android.view.View;
import android.widget.TextView;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import com.android.keyattestation.verifier.VerifiedBootState;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.shadows.ShadowLooper;

/** Unit tests for {@link AttestationUiManager}. */
@RunWith(AndroidJUnit4.class)
public final class AttestationUiManagerTest {

  private ActivityController<MainActivity> controller;
  private MainActivity activity;
  private AttestationUiManager uiManager;
  private View summaryCard;
  private TextView summaryTitle;
  private TextView summarySubtitle;

  @Before
  public void setUp() {
    controller = Robolectric.buildActivity(MainActivity.class);
    controller.get().setTheme(R.style.AppTheme);
    activity = controller.setup().get();
    uiManager = new AttestationUiManager(activity);
    summaryCard = activity.findViewById(R.id.summary_card);
    summaryTitle = activity.findViewById(R.id.summary_title);
    summarySubtitle = activity.findViewById(R.id.summary_subtitle);
  }

  @After
  public void tearDown() {
    if (controller != null) {
      controller.destroy();
    }
  }

  @Test
  public void updateSummaryStatus_verifiedAndBootVerified_showsVerifiedState() {
    uiManager.updateSummaryStatus(/* isVerified= */ true, VerifiedBootState.VERIFIED);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_verified));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_verified));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.success));
  }

  @Test
  public void updateSummaryStatus_verifiedAndSelfSigned_showsWarningState() {
    uiManager.updateSummaryStatus(/* isVerified= */ true, VerifiedBootState.SELF_SIGNED);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_warning));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_warning));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.warning));
  }

  @Test
  public void updateSummaryStatus_verifiedAndUnverifiedBoot_showsUnverifiedState() {
    uiManager.updateSummaryStatus(/* isVerified= */ true, VerifiedBootState.UNVERIFIED);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_unverified));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_unverified));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.error));
  }

  @Test
  public void updateSummaryStatus_verifiedAndFailedBoot_showsUnverifiedState() {
    uiManager.updateSummaryStatus(/* isVerified= */ true, VerifiedBootState.FAILED);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_unverified));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_unverified));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.error));
  }

  @Test
  public void updateSummaryStatus_verifiedAndNullBootState_showsUnverifiedState() {
    uiManager.updateSummaryStatus(/* isVerified= */ true, /* bootState= */ null);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_unverified));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_unverified));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.error));
  }

  @Test
  public void updateSummaryStatus_notVerified_showsUnverifiedStateRegardlessOfBootState() {
    uiManager.updateSummaryStatus(/* isVerified= */ false, VerifiedBootState.VERIFIED);
    ShadowLooper.idleMainLooper();

    assertThat(summaryCard.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(summaryTitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_title_unverified));
    assertThat(summarySubtitle.getText().toString())
        .isEqualTo(activity.getString(R.string.summary_subtitle_unverified));
    assertThat(summaryTitle.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.error));
  }

  @Test
  public void updateBootloaderBanner_locked_showsLockedStatus() {
    View banner = activity.findViewById(R.id.bootloader_banner);
    TextView statusText = activity.findViewById(R.id.bootloader_text);

    uiManager.updateBootloaderBanner(/* isLocked= */ true);
    ShadowLooper.idleMainLooper();

    assertThat(banner.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(statusText.getText().toString())
        .isEqualTo(activity.getString(R.string.bootloader_locked));
    assertThat(statusText.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.blue_dark));
  }

  @Test
  public void updateBootloaderBanner_unlocked_showsUnlockedStatus() {
    View banner = activity.findViewById(R.id.bootloader_banner);
    TextView statusText = activity.findViewById(R.id.bootloader_text);

    uiManager.updateBootloaderBanner(/* isLocked= */ false);
    ShadowLooper.idleMainLooper();

    assertThat(banner.getVisibility()).isEqualTo(View.VISIBLE);
    assertThat(statusText.getText().toString())
        .isEqualTo(activity.getString(R.string.bootloader_unlocked));
    assertThat(statusText.getCurrentTextColor())
        .isEqualTo(activity.getColor(R.color.brown_dark));
  }
}
