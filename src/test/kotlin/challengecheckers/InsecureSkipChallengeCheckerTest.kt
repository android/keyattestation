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

package com.android.keyattestation.verifier.challengecheckers

import com.google.common.truth.Truth.assertThat
import com.google.protobuf.ByteString
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.JUnit4

@RunWith(JUnit4::class)
class InsecureSkipChallengeCheckerTest {

  @Test
  fun checkChallenge_anyChallenge_returnsTrue() {
    val challengeChecker = InsecureSkipChallengeChecker
    assertThat(challengeChecker.checkChallenge(ByteString.copyFromUtf8("challenge")).get()).isTrue()
    assertThat(challengeChecker.checkChallenge(ByteString.EMPTY).get()).isTrue()
  }
}
