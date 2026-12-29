/*
 * Copyright 2024 Google LLC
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

package com.android.keyattestation.verifier

import kotlin.io.path.Path
import com.android.keyattestation.verifier.SoftwareRoot.SOFTWARE_ROOTS
import com.android.keyattestation.verifier.VerificationResult.ConstraintViolation
import com.android.keyattestation.verifier.VerificationResult.ExtensionParsingFailure
import com.android.keyattestation.verifier.VerificationResult.PathValidationFailure
import com.android.keyattestation.verifier.challengecheckers.ChallengeMatcher
import com.android.keyattestation.verifier.challengecheckers.InsecureSkipChallengeChecker
import com.android.keyattestation.verifier.testing.CertLists
import com.android.keyattestation.verifier.testing.Certs
import com.android.keyattestation.verifier.testing.FakeCalendar
import com.android.keyattestation.verifier.testing.FakeLogHook
import com.android.keyattestation.verifier.testing.TestUtils.TESTDATA_PATH
import com.android.keyattestation.verifier.testing.TestUtils.falseChecker
import com.android.keyattestation.verifier.testing.TestUtils.prodAnchors
import com.android.keyattestation.verifier.testing.TestUtils.readCertList
import com.android.keyattestation.verifier.testing.TestUtils.readJson
import com.google.common.truth.Truth.assertThat
import com.google.common.util.concurrent.Futures
import com.google.common.util.concurrent.ListenableFuture

import com.google.protobuf.ByteString
import com.google.protobuf.kotlin.toByteString
import com.google.testing.junit.testparameterinjector.TestParameterInjector
import com.google.testing.junit.testparameterinjector.TestParameters
import com.google.testing.junit.testparameterinjector.TestParameters.TestParametersValues
import com.google.testing.junit.testparameterinjector.TestParametersValuesProvider
import com.google.testing.junit.testparameterinjector.TestParametersValuesProvider.Context
import java.math.BigInteger
import java.security.cert.PKIXReason
import java.security.cert.TrustAnchor
import java.time.Instant
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.nameWithoutExtension
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlinx.coroutines.guava.await
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith

/** Unit tests for [Verifier]. */
@RunWith(TestParameterInjector::class)
class VerifierTest {
  private val testData = Path("testdata")

  private val verifier =
    Verifier(
      { prodAnchors + TrustAnchor(Certs.root, null) },
      { setOf<String>() },
      { FakeCalendar.DEFAULT.now() },
    )
  private val delayedAlwaysTrueChecker =
    object : ChallengeChecker {
      override fun checkChallenge(challenge: ByteString): ListenableFuture<Boolean> {
        return Futures.scheduleAsync(
          { Futures.immediateFuture(true) },
          5,
          TimeUnit.SECONDS,
          Executors.newSingleThreadScheduledExecutor(),
        )
      }
    }

  @Test
  @TestParameters(valuesProvider = TestCaseProvider::class)
  fun verify_validChain_returnsSuccess(model: String, sdk: Int) {
    val path = testData.resolve("${model}/sdk${sdk}")
    val pemFiles = path.listDirectoryEntries("*.pem")
    for (pemPath in pemFiles) {
      val subpath = "${model}/sdk${sdk}/${pemPath.nameWithoutExtension}"
      val json = readJson("${subpath}.json")
      val creationDateTime =
        json.softwareEnforced.creationDateTime ?: json.hardwareEnforced.creationDateTime
      assertThat(creationDateTime).isNotNull()
      val timestamp = Instant.ofEpochMilli(creationDateTime!!.toLong())

      val verifier =
        Verifier(
          { prodAnchors + SOFTWARE_ROOTS.map { TrustAnchor(it, null) } },
          { setOf<String>() },
          { timestamp },
          json.softwareEnforced.attestationApplicationId,
          constraintConfig {
            allowSoftwareRoot = true
            securityLevel { IgnoredConstraint }
            rootOfTrust { IgnoredConstraint }
            attestationApplicationId { AttestationApplicationIdConstraint.STRICT }
          },
        )
      val chain = readCertList("${subpath}.pem")
      val result =
        assertIs<VerificationResult.Success>(verifier.verify(chain, InsecureSkipChallengeChecker))
      assertThat(result.publicKey).isEqualTo(chain[0].publicKey)
      assertThat(result.challenge).isEqualTo(json.attestationChallenge)
      assertThat(result.securityLevel).isEqualTo(json.attestationSecurityLevel)
      assertThat(result.verifiedBootState)
        .isEqualTo(
          json.hardwareEnforced.rootOfTrust?.verifiedBootState ?: VerifiedBootState.UNVERIFIED
        )
      assertThat(result.deviceLocked)
        .isEqualTo(json.hardwareEnforced.rootOfTrust?.deviceLocked ?: false)
    }
  }

  class TestCaseProvider : TestParametersValuesProvider() {
    override fun provideValues(context: Context): List<TestParametersValues> {
      val testCases = com.android.keyattestation.verifier.testing.TestUtils.getTestCases()
      return testCases.map { testCase ->
        TestParametersValues.builder()
          .name("${testCase.model}_sdk${testCase.sdk}")
          .addParameter("model", testCase.model)
          .addParameter("sdk", testCase.sdk)
          .build()
      }
    }
  }

  @Test
  fun verifyAsync_validChainUsingGeneratedTrustAnchors_returnsSuccess(): Unit = runBlocking {
    val verifier = Verifier(GoogleTrustAnchors, { setOf<String>() }, { Instant.now() })
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")
    assertIs<VerificationResult.Success>(
      verifier.verifyAsync(this, chain, InsecureSkipChallengeChecker).await()
    )
  }

  @Test
  fun verifyAsync_validChain_returnsDeviceIdentity() = runBlocking {
    val chain = readCertList("blueline/sdk28/TEE_RSA_BASE+IMEI.pem")
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verifyAsync(this, chain, InsecureSkipChallengeChecker).await()
      )
    assertThat(result.attestedDeviceIds)
      .isEqualTo(
        DeviceIdentity(
          "google",
          "blueline",
          "blueline",
          null,
          setOf("990012001354866"),
          null,
          "Google",
          "Pixel 3",
        )
      )
  }

  @Test
  fun verifyAsync_challengeCheckerReturnsTrue_returnsSuccess(): Unit = runBlocking {
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")

    assertIs<VerificationResult.Success>(
      verifier.verifyAsync(this, chain, InsecureSkipChallengeChecker).await()
    )
  }

  @Test
  fun verifyAsync_challengeCheckerReturnsFalse_returnsChallengeMismatch(): Unit = runBlocking {
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")

    assertIs<VerificationResult.ChallengeMismatch>(
      verifier.verifyAsync(this, chain, falseChecker).await()
    )
  }

  @Test
  fun verify_attestationApplicationIdConstraintFails_returnsConstraintViolation() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        AttestationApplicationId(
          packages = setOf(AttestationPackageInfo("com.wrong.package", BigInteger.ONE)),
          signatures = emptySet(),
        ),
        constraintConfig { attestationApplicationId { AttestationApplicationIdConstraint.STRICT } },
      )
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")

    val result = assertIs<ConstraintViolation>(verifier.verify(chain, InsecureSkipChallengeChecker))

    assertThat(result.constraintLabel).isEqualTo("Attestation application ID")
  }

  @Test
  fun verifyAsync_unexpectedRootKey_returnsPathValidationFailure() = runBlocking {
    val result =
      assertIs<VerificationResult.PathValidationFailure>(
        verifier
          .verifyAsync(
            this,
            CertLists.wrongTrustAnchor,
            ChallengeMatcher(ByteString.copyFromUtf8("challenge")),
          )
          .await()
      )
    assertThat(result.cause.reason).isEqualTo(PKIXReason.NO_TRUST_ANCHOR)
  }

  @Test
  fun unknownTag_unknownTagReason() {
    val result =
      assertIs<ExtensionParsingFailure>(
        verifier.verify(CertLists.unknownTag, InsecureSkipChallengeChecker)
      )
    assertThat(result.cause.reason).isEqualTo(KeyAttestationReason.UNKNOWN_TAG_NUMBER)
  }

  @Test
  fun unparseableExtension_extensionParsingFailure() {
    val result =
      assertIs<ExtensionParsingFailure>(
        verifier.verify(CertLists.unparseableExtension, InsecureSkipChallengeChecker)
      )
    assertThat(result.cause.reason).isNull()
  }

  @Test
  fun targetMissingAttestationExtension_givesTargetMissingAttestationExtensionReason() {
    val result =
      assertIs<PathValidationFailure>(
        verifier.verify(CertLists.missingExtension, InsecureSkipChallengeChecker)
      )
    assertThat(result.cause.reason)
      .isEqualTo(KeyAttestationReason.TARGET_MISSING_ATTESTATION_EXTENSION)
  }

  @Test
  fun rootOfTrustMissing_givesRootOfTrustMissingReason() {
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.missingRootOfTrust, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Root of trust")
    assertThat(result.cause).contains("Root of trust")
    assertThat(result.cause).contains("Root of trust violates constraint")
  }

  @Test
  fun keyOriginNotGenerated_throwsCertPathValidatorException() {
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.importedOrigin, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Origin")
    assertThat(result.cause).contains("Origin violates constraint")
  }

  @Test
  fun mismatchedSecurityLevels_throwsCertPathValidatorException() {
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.mismatchedSecurityLevels, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Security level")
    assertThat(result.cause).contains("Security level violates constraint")
  }

  @Test
  fun teeIntermediateWithStrongBoxKeyMintAttributes_throwsConstraintViolation() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { SecurityLevelConstraint.MATCHES_CERTIFICATE } },
      )
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(
          CertLists.teeIntermediateWithStrongBoxKeyMintAttributes,
          InsecureSkipChallengeChecker,
        )
      )
    assertThat(result.constraintLabel).isEqualTo("Security level")
    assertThat(result.cause)
      .contains(
        "Security level of KeyMint (STRONG_BOX) does not match attestation certificate " + "(null)"
      )
  }

  @Test
  fun strongBoxIntermediateWithTeeKeyMintAttributes_throwsConstraintViolation() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { SecurityLevelConstraint.MATCHES_CERTIFICATE } },
      )
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(
          CertLists.strongBoxIntermediateWithTeeKeyMintAttributes,
          InsecureSkipChallengeChecker,
        )
      )
    assertThat(result.constraintLabel).isEqualTo("Security level")
    assertThat(result.cause)
      .contains(
        "Security level of KeyMint (TRUSTED_ENVIRONMENT) does not match attestation certificate " +
          "(STRONG_BOX)"
      )
  }

  @Test
  fun mismatchedSecurityLevels_customConfig_succeeds() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig = constraintConfig { securityLevel { IgnoredConstraint } },
      )
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verify(CertLists.mismatchedSecurityLevels, InsecureSkipChallengeChecker)
      )
    assertThat(result.securityLevel).isEqualTo(SecurityLevel.SOFTWARE)
  }

  @Test
  fun factoryProvisionedChain_withRemoteConstraint_failsVerification() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { ProvisioningMethodConstraint.REMOTE } },
      )
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.validFactoryProvisioned, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Provisioning method")
    assertThat(result.cause)
      .isEqualTo(
        "Provisioning method violates constraint: provisioningMethod=FACTORY_PROVISIONED, config=REMOTE"
      )
  }

  @Test
  fun factoryProvisionedChain_withFactoryConstraint_succeedsVerification() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { ProvisioningMethodConstraint.FACTORY } },
      )
    assertIs<VerificationResult.Success>(
      verifier.verify(CertLists.validFactoryProvisioned, InsecureSkipChallengeChecker)
    )
  }

  @Test
  fun rkpProvisionedChain_withFactoryConstraint_failsVerification() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { ProvisioningMethodConstraint.FACTORY } },
      )
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.validRemotelyProvisioned, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Provisioning method")
    assertThat(result.cause)
      .isEqualTo(
        "Provisioning method violates constraint: provisioningMethod=REMOTELY_PROVISIONED, config=FACTORY"
      )
  }

  @Test
  fun rkpProvisionedChain_withRemoteConstraint_succeedsVerification() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig { additionalConstraint { ProvisioningMethodConstraint.REMOTE } },
      )
    assertIs<VerificationResult.Success>(
      verifier.verify(CertLists.validRemotelyProvisioned, InsecureSkipChallengeChecker)
    )
  }

  @Test
  fun verify_maxCertificatesIssued_succeedsWithMaxDeviceInformation() {
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verify(CertLists.maxCertificatesIssued, InsecureSkipChallengeChecker)
      )
    assertThat(result.deviceInformation?.certificatesIssued).isEqualTo(Int.MAX_VALUE)
  }

  @Test
  fun verify_outOfBoundsCertificatesIssued_succeedsWithMaxDeviceInformationAndLogs() {
    val logHook = FakeLogHook()
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verify(
          readCertList("invalid/out_of_bounds_certificates_issued.pem"),
          InsecureSkipChallengeChecker,
          log = logHook,
        )
      )
    assertThat(result.deviceInformation?.certificatesIssued).isEqualTo(Int.MAX_VALUE)
    assertThat(logHook.fakeVerifyRequestLog.infoMessages)
      .contains("certificatesIssued value (${Int.MAX_VALUE.toLong() + 1}) exceeds Int.MAX_VALUE")
  }

  @Test
  fun verify_negativeCertificatesIssued_succeedsWithZeroDeviceInformationAndLogs() {
    val logHook = FakeLogHook()
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verify(
          readCertList("invalid/negative_certificates_issued.pem"),
          InsecureSkipChallengeChecker,
          log = logHook,
        )
      )
    assertThat(result.deviceInformation?.certificatesIssued).isEqualTo(0)
    assertThat(logHook.fakeVerifyRequestLog.infoMessages)
      .contains("certificatesIssued value (${Int.MIN_VALUE.toLong() - 1}) is negative")
  }

  @Test
  fun importedOrigins_customConfig_succeeds() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig {
            keyOrigin {
              AttributeConstraint.STRICT("Test", Origin.IMPORTED) { it.hardwareEnforced.origin }
            }
          },
      )
    assertIs<VerificationResult.Success>(
      verifier.verify(CertLists.importedOrigin, InsecureSkipChallengeChecker)
    )
  }

  @Test
  fun softwareRootOfTrust_customConfig_succeeds() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig = constraintConfig { rootOfTrust { IgnoredConstraint } },
      )
    assertIs<VerificationResult.Success>(
      verifier.verify(CertLists.missingRootOfTrust, InsecureSkipChallengeChecker)
    )
  }

  @Test
  fun unorderedTags_customConfig_throwsCertPathValidatorException() {
    val verifier =
      Verifier(
        { prodAnchors + TrustAnchor(Certs.root, null) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
        constraintConfig =
          constraintConfig {
            additionalConstraint { TagOrderConstraint.STRICT }
            additionalConstraint { IgnoredConstraint }
          },
      )
    val result =
      assertIs<ConstraintViolation>(
        verifier.verify(CertLists.unorderedTags, InsecureSkipChallengeChecker)
      )
    assertThat(result.constraintLabel).isEqualTo("Tag order")
    assertThat(result.cause).contains("Authorization list tags must be in ascending order")
  }

  @Test
  fun verifyAsync_failure_inputChainLogged(): Unit = runBlocking {
    val logHook = FakeLogHook()
    assertIs<VerificationResult.PathValidationFailure>(
      verifier
        .verifyAsync(
          this,
          CertLists.wrongTrustAnchor,
          ChallengeMatcher(ByteString.copyFromUtf8("challenge")),
          log = logHook,
        )
        .await()
    )
    assertThat(logHook.fakeVerifyRequestLog.inputChain)
      .isEqualTo(CertLists.wrongTrustAnchor.map { it.encoded.toByteString() })
  }

  @Test
  fun verifyAsync_success_keyDescriptionLogged(): Unit = runBlocking {
    val logHook = FakeLogHook()
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")
    assertIs<VerificationResult.Success>(
      verifier.verifyAsync(this, chain, InsecureSkipChallengeChecker, log = logHook).await()
    )
    assertThat(logHook.fakeVerifyRequestLog.keyDescription)
      .isEqualTo(chain.first().keyDescription())
  }

  @Test
  fun verify_pathValidationFailure_provisioningInfoNotPopulated() {
    val untrustingVerifier =
      Verifier({ prodAnchors }, { setOf<String>() }, { FakeCalendar.DEFAULT.now() })
    val logHook = FakeLogHook()
    assertIs<PathValidationFailure>(
      untrustingVerifier.verify(
        CertLists.validRemotelyProvisioned,
        InsecureSkipChallengeChecker,
        log = logHook,
      )
    )
    assertThat(logHook.fakeVerifyRequestLog.provisioningInfoMap).isNull()
  }

  @Test
  fun verifyAsync_malformedPatchLevel_logsInfo(): Unit = runBlocking {
    val verifierWithTestRoot =
      Verifier(
        { setOf(TrustAnchor(Certs.root, null)) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
      )
    val logHook = FakeLogHook()
    assertIs<VerificationResult.Success>(
      verifierWithTestRoot
        .verifyAsync(
          this,
          CertLists.invalidBootPatchLevel,
          InsecureSkipChallengeChecker,
          log = logHook,
        )
        .await()
    )
    assertThat(logHook.fakeVerifyRequestLog.infoMessages).isNotEmpty()
  }

  @Test
  fun verifyAsync_malformedDeviceLocked_logsInfo(): Unit = runBlocking {
    val logHook = FakeLogHook()
    val chain = readCertList("invalid/malformed_rot_device_locked.pem")
    val result =
      assertIs<VerificationResult.Success>(
        verifier.verifyAsync(this, chain, InsecureSkipChallengeChecker, log = logHook).await()
      )
    assertThat(result.deviceLocked).isTrue()
    assertThat(logHook.fakeVerifyRequestLog.infoMessages)
      .contains("Non-DER encoded boolean in RootOfTrust.deviceLocked: 1")
  }

  @Test
  fun verifyAsync_invalidKeySize_logsInfo(): Unit = runBlocking {
    val verifierWithTestRoot =
      Verifier(
        { setOf(TrustAnchor(Certs.root, null)) },
        { setOf<String>() },
        { FakeCalendar.DEFAULT.now() },
      )
    val logHook = FakeLogHook()
    assertIs<VerificationResult.Success>(
      verifierWithTestRoot
        .verifyAsync(this, CertLists.invalidKeySize, InsecureSkipChallengeChecker, log = logHook)
        .await()
    )
    assertThat(logHook.fakeVerifyRequestLog.infoMessages).isNotEmpty()
  }

  @Test
  fun verifyAsync_longDelay_successfullyAwaitsChallengeCheck(): Unit = runBlocking {
    val chain = readCertList("blueline/sdk28/TEE_EC_NONE.pem")

    assertIs<VerificationResult.Success>(
      verifier.verifyAsync(this, chain, delayedAlwaysTrueChecker).await()
    )
  }

  @Test
  fun init_softwareRootAsTrustAnchor_fails() {
    assertFailsWith<IllegalArgumentException> {
      Verifier(
        { setOf(TrustAnchor(SOFTWARE_ROOTS.first(), null)) },
        { setOf<String>() },
        { Instant.now() },
      )
    }
  }
}
