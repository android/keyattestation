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

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.CborException
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.MajorType
import co.nstant.`in`.cbor.model.Map as CborModelMap
import co.nstant.`in`.cbor.model.NegativeInteger
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.Special
import co.nstant.`in`.cbor.model.SpecialType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import com.google.errorprone.annotations.Immutable
import com.google.protobuf.ByteString
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.YearMonth
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import kotlin.text.Charsets.UTF_8
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x509.Extension

/**
 * Limits on input sizes when parsing extensions from attestation certificates.
 *
 * @param maxPackages Maximum number of package infos allowed in an [AttestationApplicationId].
 * @param maxSignatures Maximum number of signatures allowed in an [AttestationApplicationId].
 *   Default matches the value in ApkSigner in AOSP (APK v3 only allows 1 signature, so 10 is for
 *   legacy APKs).
 * @param maxCborPreallocationSize Maximum of any pre-allocated CBOR parser buffers. These buffers
 *   are an optimization only. If the input data is larger than this value, the parser will allocate
 *   larger buffers as needed while parsing the input.
 */
@Immutable
data class InputLimits
@JvmOverloads
constructor(
  val maxPackages: Int = 32,
  val maxSignatures: Int = 10,
  val maxCborPreallocationSize: Int = 4096,
) {
  init {
    require(maxPackages > 0) { "maxPackages must be > 0, was $maxPackages" }
    require(maxSignatures > 0) { "maxSignatures must be > 0, was $maxSignatures" }
    require(maxCborPreallocationSize > 0) {
      "maxCborPreallocationSize must be > 0, was $maxCborPreallocationSize"
    }
  }
}

data class ExtensionParsingException
@JvmOverloads
constructor(
  override val message: String,
  val reason: KeyAttestationReason? = null,
  override val cause: Throwable? = null,
) : Exception(message, cause)

@Immutable
data class ProvisioningInfoMap(
  val certificatesIssued: Int,
) {
  fun cborEncode(): ByteArray {
    val map = CborModelMap()
    map.put(UnsignedInteger(CERTIFICATES_ISSUED_TAG), certificatesIssued.asDataItem())
    return cborEncode(map)
  }

  fun encodeToAsn1(): ByteArray = DEROctetString(cborEncode()).encoded

  companion object {
    /* OID for the provisioning info map extension.
     * https://developer.android.com/privacy-and-security/security-key-attestation#provisioning_attestation_ext_schema
     */
    @JvmField val OID = ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")
    private const val CERTIFICATES_ISSUED_TAG = 1L

    @JvmStatic
    @JvmOverloads
    fun parseFrom(
      cert: X509Certificate,
      inputLimits: InputLimits = InputLimits(),
      logFn: (String) -> Unit = {},
    ): ProvisioningInfoMap? =
      cert.getExtensionValue(OID.id)?.let { parseFrom(it, inputLimits, logFn) }

    @JvmStatic
    @JvmOverloads
    fun parseFrom(
      bytes: ByteArray?,
      inputLimits: InputLimits = InputLimits(),
      logFn: (String) -> Unit = {},
    ): ProvisioningInfoMap =
      try {
        val cborBytes = ASN1OctetString.getInstance(bytes).octets
        from(cborDecode(cborBytes, inputLimits).asMap(), logFn)
      } catch (e: CborException) {
        throw IllegalArgumentException(e)
      }

    private fun from(seq: CborModelMap, logFn: (String) -> Unit = {}): ProvisioningInfoMap {
      require(seq.keys.size >= 1)
      val certificatesIssued =
        seq.get(UnsignedInteger(CERTIFICATES_ISSUED_TAG)).asBigInteger().let { value ->
          when {
            value < BigInteger.ZERO -> {
              logFn("certificatesIssued value ($value) is negative")
              0
            }
            value > Int.MAX_VALUE.toBigInteger() -> {
              logFn("certificatesIssued value ($value) exceeds Int.MAX_VALUE")
              Int.MAX_VALUE
            }
            else -> value.toInt()
          }
        }
      return ProvisioningInfoMap(
        certificatesIssued = certificatesIssued,
      )
    }
  }
}

@Immutable
data class DeviceIdentity(
  val brand: String? = null,
  val device: String? = null,
  val product: String? = null,
  val serialNumber: String? = null,
  // TODO(google-internal bug): Look into using ImmutableSet.
  @SuppressWarnings("Immutable") val imeis: Set<String> = emptySet(),
  val meid: String? = null,
  val manufacturer: String? = null,
  val model: String? = null,
) {
  companion object {
    @JvmStatic
    fun parseFrom(description: KeyDescription) =
      DeviceIdentity(
        description.hardwareEnforced.attestationIdBrand,
        description.hardwareEnforced.attestationIdDevice,
        description.hardwareEnforced.attestationIdProduct,
        description.hardwareEnforced.attestationIdSerial,
        setOfNotNull(
          description.hardwareEnforced.attestationIdImei,
          description.hardwareEnforced.attestationIdSecondImei,
        ),
        description.hardwareEnforced.attestationIdMeid,
        description.hardwareEnforced.attestationIdManufacturer,
        description.hardwareEnforced.attestationIdModel,
      )
  }
}

/**
 * Representation of the KeyDescription sequence contained within the Key Attestation extension.
 *
 * Parsing of this object is mostly lenient by default. Lenient parsing means that malformed or
 * missing fields are omitted, set to the lowest possible value, or set to the clearly intended one.
 *
 * @see https://source.android.com/docs/security/features/keystore/attestation#keydescription-fields
 */
@Immutable
data class KeyDescription(
  val attestationVersion: BigInteger,
  val attestationSecurityLevel: SecurityLevel,
  val keyMintVersion: BigInteger,
  val keyMintSecurityLevel: SecurityLevel,
  val attestationChallenge: ByteString,
  val uniqueId: ByteString,
  val softwareEnforced: AuthorizationList,
  val hardwareEnforced: AuthorizationList,
) {
  fun asExtension(): Extension {
    return Extension(OID, /* critical= */ false, encodeToAsn1())
  }

  fun encodeToAsn1(): ByteArray =
    buildList {
        add(attestationVersion.toAsn1())
        add(attestationSecurityLevel.toAsn1())
        add(keyMintVersion.toAsn1())
        add(keyMintSecurityLevel.toAsn1())
        add(attestationChallenge.toAsn1())
        add(uniqueId.toAsn1())
        add(softwareEnforced.toAsn1())
        add(hardwareEnforced.toAsn1())
      }
      .let { DERSequence(it.toTypedArray()).encoded }

  companion object {
    /* OID for the key attestation extension.
     * https://source.android.com/docs/security/features/keystore/attestation#schema
     */
    @JvmField val OID = ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")

    @JvmStatic
    @JvmOverloads
    @Throws(ExtensionParsingException::class)
    fun parseFrom(
      cert: X509Certificate,
      logFn: (String) -> Unit = {},
      inputLimits: InputLimits = InputLimits(),
    ) =
      cert
        .getExtensionValue(OID.id)
        ?.let { ASN1OctetString.getInstance(it).octets }
        ?.let { parseFrom(it, logFn, inputLimits) }

    @JvmStatic
    @JvmOverloads
    @Throws(ExtensionParsingException::class)
    fun parseFrom(
      bytes: ByteArray,
      logFn: (String) -> Unit = {},
      inputLimits: InputLimits = InputLimits(),
    ) =
      try {
        from(ASN1Sequence.getInstance(bytes), logFn, inputLimits)
      } catch (e: NullPointerException) {
        // Workaround for a NPE in BouncyCastle.
        // https://github.com/bcgit/bc-java/blob/228211ecb973fe87fdd0fc4ab16ba0446ec1a29c/core/src/main/java/org/bouncycastle/asn1/ASN1UniversalType.java#L24
        throw IllegalArgumentException(e)
      }

    private fun from(
      seq: ASN1Sequence,
      logFn: (String) -> Unit = {},
      inputLimits: InputLimits = InputLimits(),
    ): KeyDescription {
      require(seq.size() == 8)
      return KeyDescription(
        attestationVersion = seq.getObjectAt(0).toInt(),
        attestationSecurityLevel = seq.getObjectAt(1).toSecurityLevel(),
        keyMintVersion = seq.getObjectAt(2).toInt(),
        keyMintSecurityLevel = seq.getObjectAt(3).toSecurityLevel(),
        attestationChallenge = seq.getObjectAt(4).toByteString(),
        uniqueId = seq.getObjectAt(5).toByteString(),
        softwareEnforced = seq.getObjectAt(6).toAuthorizationList(logFn, inputLimits),
        hardwareEnforced = seq.getObjectAt(7).toAuthorizationList(logFn, inputLimits),
      )
    }
  }
}

/**
 * Representation of the SecurityLevel enum contained within [KeyDescription].
 *
 * @see https://source.android.com/docs/security/features/keystore/attestation#securitylevel-values
 */
enum class SecurityLevel(val value: Int) {
  SOFTWARE(0),
  TRUSTED_ENVIRONMENT(1),
  STRONG_BOX(2);

  internal fun toAsn1() = ASN1Enumerated(value)
}

/**
 * Representation of the Origin enum contained within [KeyDescription].
 *
 * @see
 *   https://cs.android.com/android/platform/superproject/main/+/main:hardware/interfaces/security/keymint/aidl/android/hardware/security/keymint/KeyOrigin.aidl
 */
enum class Origin(val value: Long) {
  GENERATED(0),
  DERIVED(1),
  IMPORTED(2),
  RESERVED(3),
  SECURELY_IMPORTED(4);

  fun toAsn1() = ASN1Integer(value)
}

/**
 * KeyMint tag names and IDs.
 *
 * @see
 *   https://cs.android.com/android/platform/superproject/main/+/main:hardware/interfaces/security/keymint/aidl/android/hardware/security/keymint/Tag.aidl
 */
enum class KeyMintTag(val value: Int) {
  PURPOSE(1),
  ALGORITHM(2),
  KEY_SIZE(3),
  BLOCK_MODE(4),
  DIGEST(5),
  PADDING(6),
  EC_CURVE(10),
  ML_DSA_VARIANT(11),
  RSA_PUBLIC_EXPONENT(200),
  RSA_OAEP_MGF_DIGEST(203),
  ACTIVE_DATE_TIME(400),
  ORIGINATION_EXPIRE_DATE_TIME(401),
  USAGE_EXPIRE_DATE_TIME(402),
  USAGE_COUNT_LIMIT(405),
  NO_AUTH_REQUIRED(503),
  USER_AUTH_TYPE(504),
  AUTH_TIMEOUT(505),
  ALLOW_WHILE_ON_BODY(506),
  TRUSTED_USER_PRESENCE_REQUIRED(507),
  TRUSTED_CONFIRMATION_REQUIRED(508),
  UNLOCKED_DEVICE_REQUIRED(509),
  CREATION_DATE_TIME(701),
  ORIGIN(702),
  ROLLBACK_RESISTANT(703),
  ROOT_OF_TRUST(704),
  OS_VERSION(705),
  OS_PATCH_LEVEL(706),
  ATTESTATION_APPLICATION_ID(709),
  ATTESTATION_ID_BRAND(710),
  ATTESTATION_ID_DEVICE(711),
  ATTESTATION_ID_PRODUCT(712),
  ATTESTATION_ID_SERIAL(713),
  ATTESTATION_ID_IMEI(714),
  ATTESTATION_ID_MEID(715),
  ATTESTATION_ID_MANUFACTURER(716),
  ATTESTATION_ID_MODEL(717),
  VENDOR_PATCH_LEVEL(718),
  BOOT_PATCH_LEVEL(719),
  ATTESTATION_ID_SECOND_IMEI(723),
  MODULE_HASH(724);

  // The following tags are intentionally unsupported:
  // 7 (callerNonce): Used in symmetric ciphers only
  // 8 (minMacLength): Used in symmetric ciphers only
  // 303 (rollbackResistance): Not usable by 3p apps (framework API is hidden)
  // 305 (earlyBootOnly): Not usable by 3p apps
  // 502 (userSecureId): Not usable by 3p apps (framework API is hidden)
  // 720 (deviceUniqueAttestation): Not widely used.

  companion object {
    fun from(value: Int) =
      values().firstOrNull { it.value == value }
        ?: throw ExtensionParsingException(
          "unknown tag number: $value",
          KeyAttestationReason.UNKNOWN_TAG_NUMBER,
        )
  }
}

/**
 * Representation of the AuthorizationList sequence contained within [KeyDescription].
 *
 * @see
 *   https://source.android.com/docs/security/features/keystore/attestation#authorizationlist-fields
 */
@Immutable
data class AuthorizationList(
  @SuppressWarnings("Immutable") val purposes: Set<BigInteger>? = null,
  val algorithms: BigInteger? = null,
  val keySize: BigInteger? = null,
  @SuppressWarnings("Immutable") val blockModes: Set<BigInteger>? = null,
  @SuppressWarnings("Immutable") val digests: Set<BigInteger>? = null,
  @SuppressWarnings("Immutable") val paddings: Set<BigInteger>? = null,
  val ecCurve: BigInteger? = null,
  val mlDsaVariant: BigInteger? = null,
  val rsaPublicExponent: BigInteger? = null,
  @SuppressWarnings("Immutable") val rsaOaepMgfDigests: Set<BigInteger>? = null,
  val activeDateTime: BigInteger? = null,
  val originationExpireDateTime: BigInteger? = null,
  val usageExpireDateTime: BigInteger? = null,
  val usageCountLimit: BigInteger? = null,
  val noAuthRequired: Boolean? = null,
  val userAuthType: BigInteger? = null,
  val authTimeout: BigInteger? = null,
  val trustedUserPresenceRequired: Boolean? = null,
  val trustedConfirmationRequired: Boolean? = null,
  val unlockedDeviceRequired: Boolean? = null,
  val creationDateTime: BigInteger? = null,
  val origin: Origin? = null,
  val rollbackResistant: Boolean? = null,
  val rootOfTrust: RootOfTrust? = null,
  val osVersion: BigInteger? = null,
  val osPatchLevel: PatchLevel? = null,
  val attestationApplicationId: AttestationApplicationId? = null,
  val attestationIdBrand: String? = null,
  val attestationIdDevice: String? = null,
  val attestationIdProduct: String? = null,
  val attestationIdSerial: String? = null,
  val attestationIdImei: String? = null,
  val attestationIdMeid: String? = null,
  val attestationIdManufacturer: String? = null,
  val attestationIdModel: String? = null,
  val vendorPatchLevel: PatchLevel? = null,
  val bootPatchLevel: PatchLevel? = null,
  val attestationIdSecondImei: String? = null,
  val moduleHash: ByteString? = null,
  @Transient @get:JvmName("areTagsOrdered") internal val areTagsOrdered: Boolean = true,
) {
  /**
   * Converts the representation of an [AuthorizationList] to an ASN.1 sequence.
   *
   * Properties that are null are not included in the sequence.
   */
  internal fun toAsn1() =
    buildList {
        purposes?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.PURPOSE)) }
        algorithms?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ALGORITHM)) }
        keySize?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.KEY_SIZE)) }
        blockModes?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.BLOCK_MODE)) }
        digests?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.DIGEST)) }
        paddings?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.PADDING)) }
        ecCurve?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.EC_CURVE)) }
        mlDsaVariant?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ML_DSA_VARIANT)) }
        rsaPublicExponent?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.RSA_PUBLIC_EXPONENT)) }
        rsaOaepMgfDigests?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.RSA_OAEP_MGF_DIGEST)) }
        activeDateTime?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ACTIVE_DATE_TIME)) }
        originationExpireDateTime?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ORIGINATION_EXPIRE_DATE_TIME))
        }
        usageExpireDateTime?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.USAGE_EXPIRE_DATE_TIME))
        }
        usageCountLimit?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.USAGE_COUNT_LIMIT)) }
        if (noAuthRequired != null) {
          check(noAuthRequired) { "noAuthRequired must be null or true" }
          add(DERNull.INSTANCE.toTaggedObject(KeyMintTag.NO_AUTH_REQUIRED))
        }
        userAuthType?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.USER_AUTH_TYPE)) }
        authTimeout?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.AUTH_TIMEOUT)) }
        if (trustedUserPresenceRequired != null) {
          check(trustedUserPresenceRequired) { "trustedUserPresenceRequired must be null or true" }
          add(DERNull.INSTANCE.toTaggedObject(KeyMintTag.TRUSTED_USER_PRESENCE_REQUIRED))
        }
        if (trustedConfirmationRequired != null) {
          check(trustedConfirmationRequired) { "trustedConfirmationRequired must be null or true" }
          add(DERNull.INSTANCE.toTaggedObject(KeyMintTag.TRUSTED_CONFIRMATION_REQUIRED))
        }
        if (unlockedDeviceRequired != null) {
          check(unlockedDeviceRequired) { "unlockedDeviceRequired must be null or true" }
          add(DERNull.INSTANCE.toTaggedObject(KeyMintTag.UNLOCKED_DEVICE_REQUIRED))
        }
        creationDateTime?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.CREATION_DATE_TIME)) }
        origin?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ORIGIN)) }
        if (rollbackResistant != null) {
          check(rollbackResistant) { "rollbackResistant must be null or true" }
          add(DERNull.INSTANCE.toTaggedObject(KeyMintTag.ROLLBACK_RESISTANT))
        }
        rootOfTrust?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ROOT_OF_TRUST)) }
        osVersion?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.OS_VERSION)) }
        osPatchLevel?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.OS_PATCH_LEVEL)) }
        attestationApplicationId?.toAsn1()?.let {
          add(DEROctetString(it).toTaggedObject(KeyMintTag.ATTESTATION_APPLICATION_ID))
        }
        attestationIdBrand?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_BRAND))
        }
        attestationIdDevice?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_DEVICE))
        }
        attestationIdProduct?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_PRODUCT))
        }
        attestationIdSerial?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_SERIAL))
        }
        attestationIdImei?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_IMEI)) }
        attestationIdMeid?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_MEID)) }
        attestationIdManufacturer?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_MANUFACTURER))
        }
        attestationIdModel?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_MODEL))
        }
        vendorPatchLevel?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.VENDOR_PATCH_LEVEL)) }
        bootPatchLevel?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.BOOT_PATCH_LEVEL)) }
        attestationIdSecondImei?.toAsn1()?.let {
          add(it.toTaggedObject(KeyMintTag.ATTESTATION_ID_SECOND_IMEI))
        }
        moduleHash?.toAsn1()?.let { add(it.toTaggedObject(KeyMintTag.MODULE_HASH)) }
      }
      .let { DERSequence(it.toTypedArray()) }

  internal companion object {

    private class ASN1Converter(
      private val objects: Map<KeyMintTag, ASN1Encodable>,
      private val logFn: (String) -> Unit,
    ) {
      fun <T> parse(tag: KeyMintTag, transform: (ASN1Encodable) -> T): T? {
        return try {
          objects[tag]?.let(transform)
        } catch (e: ExtensionParsingException) {
          logFn("Exception when parsing ${tag.name.lowercase()}: ${e.message}")
          null
        }
      }

      fun parseInt(tag: KeyMintTag) = parse(tag) { it.toInt() }

      fun parseIntSet(tag: KeyMintTag) =
        parse(tag) { it.toSet<ASN1Integer>().map { innerIt -> innerIt.value }.toSet() }

      fun parseStr(tag: KeyMintTag) = parse(tag) { it.toStr() }

      fun parseByteString(tag: KeyMintTag) = parse(tag) { it.toByteString() }

      fun parsePatchLevel(tag: KeyMintTag, partition: String) =
        parse(tag) { it.toPatchLevel(partition, logFn) }
    }

    fun from(
      seq: ASN1Sequence,
      logFn: (String) -> Unit = { _ -> },
      inputLimits: InputLimits = InputLimits(),
    ): AuthorizationList {
      val objects = seq.associate {
        require(it is ASN1TaggedObject) {
          "Must be an ASN1TaggedObject, was ${it::class.simpleName}"
        }
        KeyMintTag.from(it.tagNo) to it.explicitBaseObject
      }

      /**
       * X.680 section 8.6
       *
       * The canonical order for tags is based on the outermost tag of each type and is defined as
       * follows:
       * 1. those elements or alternatives with universal class tags shall appear first, followed by
       *    those with application class tags, followed by those with context-specific tags,
       *    followed by those with private class tags;
       * 2. within each class of tags, the elements or alternatives shall appear in ascending order
       *    of their tag numbers.
       */
      val areTagsOrdered = (objects.keys.zipWithNext().all { (lhs, rhs) -> rhs > lhs })
      if (!areTagsOrdered) {
        logFn("AuthorizationList tags should appear in ascending order")
      }

      val converter = ASN1Converter(objects, logFn)
      return AuthorizationList(
        purposes = converter.parseIntSet(KeyMintTag.PURPOSE),
        algorithms = converter.parseInt(KeyMintTag.ALGORITHM),
        keySize = converter.parseInt(KeyMintTag.KEY_SIZE),
        blockModes = converter.parseIntSet(KeyMintTag.BLOCK_MODE),
        digests = converter.parseIntSet(KeyMintTag.DIGEST),
        paddings = converter.parseIntSet(KeyMintTag.PADDING),
        ecCurve = converter.parseInt(KeyMintTag.EC_CURVE),
        mlDsaVariant = converter.parseInt(KeyMintTag.ML_DSA_VARIANT),
        rsaPublicExponent = converter.parseInt(KeyMintTag.RSA_PUBLIC_EXPONENT),
        rsaOaepMgfDigests = converter.parseIntSet(KeyMintTag.RSA_OAEP_MGF_DIGEST),
        activeDateTime = converter.parseInt(KeyMintTag.ACTIVE_DATE_TIME),
        originationExpireDateTime = converter.parseInt(KeyMintTag.ORIGINATION_EXPIRE_DATE_TIME),
        usageExpireDateTime = converter.parseInt(KeyMintTag.USAGE_EXPIRE_DATE_TIME),
        usageCountLimit = converter.parseInt(KeyMintTag.USAGE_COUNT_LIMIT),
        noAuthRequired = if (objects.containsKey(KeyMintTag.NO_AUTH_REQUIRED)) true else null,
        userAuthType = converter.parseInt(KeyMintTag.USER_AUTH_TYPE),
        authTimeout = converter.parseInt(KeyMintTag.AUTH_TIMEOUT),
        trustedUserPresenceRequired =
          if (objects.containsKey(KeyMintTag.TRUSTED_USER_PRESENCE_REQUIRED)) true else null,
        trustedConfirmationRequired =
          if (objects.containsKey(KeyMintTag.TRUSTED_CONFIRMATION_REQUIRED)) true else null,
        unlockedDeviceRequired =
          if (objects.containsKey(KeyMintTag.UNLOCKED_DEVICE_REQUIRED)) true else null,
        creationDateTime = converter.parseInt(KeyMintTag.CREATION_DATE_TIME),
        origin = converter.parse(KeyMintTag.ORIGIN) { it.toOrigin() },
        rollbackResistant = if (objects.containsKey(KeyMintTag.ROLLBACK_RESISTANT)) true else null,
        rootOfTrust = converter.parse(KeyMintTag.ROOT_OF_TRUST) { it.toRootOfTrust(logFn) },
        osVersion = converter.parseInt(KeyMintTag.OS_VERSION),
        osPatchLevel = converter.parsePatchLevel(KeyMintTag.OS_PATCH_LEVEL, "OS"),
        attestationApplicationId =
          converter.parse(KeyMintTag.ATTESTATION_APPLICATION_ID) {
            it.toAttestationApplicationId(inputLimits)
          },
        attestationIdBrand = converter.parseStr(KeyMintTag.ATTESTATION_ID_BRAND),
        attestationIdDevice = converter.parseStr(KeyMintTag.ATTESTATION_ID_DEVICE),
        attestationIdProduct = converter.parseStr(KeyMintTag.ATTESTATION_ID_PRODUCT),
        attestationIdSerial = converter.parseStr(KeyMintTag.ATTESTATION_ID_SERIAL),
        attestationIdImei = converter.parseStr(KeyMintTag.ATTESTATION_ID_IMEI),
        attestationIdMeid = converter.parseStr(KeyMintTag.ATTESTATION_ID_MEID),
        attestationIdManufacturer = converter.parseStr(KeyMintTag.ATTESTATION_ID_MANUFACTURER),
        attestationIdModel = converter.parseStr(KeyMintTag.ATTESTATION_ID_MODEL),
        vendorPatchLevel = converter.parsePatchLevel(KeyMintTag.VENDOR_PATCH_LEVEL, "vendor"),
        bootPatchLevel = converter.parsePatchLevel(KeyMintTag.BOOT_PATCH_LEVEL, "boot"),
        attestationIdSecondImei = converter.parseStr(KeyMintTag.ATTESTATION_ID_SECOND_IMEI),
        moduleHash = converter.parseByteString(KeyMintTag.MODULE_HASH),
        areTagsOrdered = areTagsOrdered,
      )
    }
  }
}

@Immutable
data class PatchLevel(val yearMonth: YearMonth, val version: Int? = null) {
  fun toAsn1(): ASN1Encodable = ASN1Integer(this.toString().toBigInteger())

  override fun toString(): String {
    val yearMonthString = DateTimeFormatter.ofPattern("yyyyMM").format(this.yearMonth)
    if (this.version != null) return String.format("$yearMonthString%02d", this.version)
    return yearMonthString
  }

  companion object {
    fun from(
      patchLevel: ASN1Encodable,
      partitionName: String = "",
      logFn: (String) -> Unit = { _ -> },
    ): PatchLevel? {
      check(patchLevel is ASN1Integer) {
        "Must be an ASN1Integer, was ${patchLevel::class.simpleName}"
      }
      return from(patchLevel.value.toString(), partitionName, logFn)
    }

    @JvmStatic
    @JvmOverloads
    fun from(
      patchLevel: String,
      partitionName: String = "",
      logFn: (String) -> Unit = { _ -> },
    ): PatchLevel? {
      if (patchLevel.length != 6 && patchLevel.length != 8) {
        logFn("Invalid $partitionName patch level: $patchLevel")
        return null
      }
      try {
        val yearMonth =
          DateTimeFormatter.ofPattern("yyyyMM").parse(patchLevel.substring(0, 6), YearMonth::from)
        val version = if (patchLevel.length == 8) patchLevel.substring(6).toInt() else null
        return PatchLevel(yearMonth, version)
      } catch (e: DateTimeParseException) {
        logFn("Invalid $partitionName patch level: $patchLevel")
        return null
      }
    }
  }
}

/**
 * Representation of the AttestationApplicationId sequence contained within [AuthorizationList].
 *
 * @see
 *   https://source.android.com/docs/security/features/keystore/attestation#attestationapplicationid-schema
 */
@Immutable
data class AttestationApplicationId(
  @SuppressWarnings("Immutable") val packages: Set<AttestationPackageInfo>,
  @SuppressWarnings("Immutable") val signatures: Set<ByteString>,
) {
  fun toAsn1() =
    buildList {
        add(DERSet(packages.map { it.toAsn1() }.toTypedArray()))
        add(DERSet(signatures.map { it.toAsn1() }.toTypedArray()))
      }
      .let { DERSequence(it.toTypedArray()) }

  /**
   * Checks if the AttestationApplicationId is satisfied by the [candidate]
   * AttestationApplicationId.
   *
   * @param candidate The actual AttestationApplicationId.
   * @return True if the candidate satisfies the AttestationApplicationId, false otherwise.
   */
  fun isSatisfiedBy(candidate: AttestationApplicationId?): Boolean {
    if (candidate == null) return false

    if (packages.isNotEmpty()) {
      if (packages.none { it.isSatisfiedBy(candidate.packages) }) return false
    }

    if (signatures.isNotEmpty()) {
      if (signatures.none { it in candidate.signatures }) return false
    }
    return true
  }

  companion object {
    internal fun from(
      seq: ASN1Sequence,
      inputLimits: InputLimits = InputLimits(),
    ): AttestationApplicationId {
      require(seq.size() == 2)
      val packagesSet = seq.getObjectAt(0)
      if (packagesSet is ASN1Set && packagesSet.size() > inputLimits.maxPackages) {
        throw ExtensionParsingException(
          "AttestationApplicationId contains too many packages (${packagesSet.size()} > ${inputLimits.maxPackages})"
        )
      }
      val signaturesSet = seq.getObjectAt(1)
      if (signaturesSet is ASN1Set && signaturesSet.size() > inputLimits.maxSignatures) {
        throw ExtensionParsingException(
          "AttestationApplicationId contains too many signatures (${signaturesSet.size()} > ${inputLimits.maxSignatures})"
        )
      }
      val attestationPackageInfos = (packagesSet.toSet<ASN1Sequence>())
      val signatureDigests = (signaturesSet.toSet<ASN1OctetString>())
      return AttestationApplicationId(
        attestationPackageInfos.map { AttestationPackageInfo.from(it) }.toSet(),
        signatureDigests.map { it.toByteString() }.toSet(),
      )
    }
  }
}

/**
 * Representation of the AttestationPackageInfo sequence contained within
 * [AttestationApplicationId].
 *
 * @see
 *   https://source.android.com/docs/security/features/keystore/attestation#attestationapplicationid-schema
 */
data class AttestationPackageInfo(val name: String, val version: BigInteger) {
  fun toAsn1() =
    buildList {
        add(name.toAsn1())
        add(version.toAsn1())
      }
      .let { DERSequence(it.toTypedArray()) }

  internal fun isSatisfiedBy(candidate: Set<AttestationPackageInfo>) = candidate.any {
    it.name == name && it.version >= version
  }

  internal companion object {
    fun from(attestationPackageInfo: ASN1Sequence): AttestationPackageInfo {
      require(attestationPackageInfo.size() == 2) {
        "AttestationPackageInfo sequence must have 2 elements, had ${attestationPackageInfo.size()}"
      }
      return AttestationPackageInfo(
        name = attestationPackageInfo.getObjectAt(0).toStr(),
        version = attestationPackageInfo.getObjectAt(1).toInt(),
      )
    }
  }
}

/**
 * Representation of the RootOfTrust sequence contained within [AuthorizationList].
 *
 * @see https://source.android.com/docs/security/features/keystore/attestation#rootoftrust-fields
 */
@Immutable
data class RootOfTrust(
  val verifiedBootKey: ByteString,
  val deviceLocked: Boolean,
  val verifiedBootState: VerifiedBootState,
  val verifiedBootHash: ByteString? = null,
) {
  fun toAsn1() =
    buildList {
        add(verifiedBootKey.toAsn1())
        add(deviceLocked.toAsn1())
        add(verifiedBootState.toAsn1())
        verifiedBootHash?.let { add(it.toAsn1()) }
      }
      .let { DERSequence(it.toTypedArray()) }

  internal fun normalizedVerifiedBootState(logFn: (String) -> Unit = { _ -> }): VerifiedBootState {
    return when (verifiedBootState) {
      VerifiedBootState.VERIFIED,
      VerifiedBootState.SELF_SIGNED -> {
        if (!deviceLocked) {
          logFn("Device is unlocked but verified boot state is ${verifiedBootState}")
          VerifiedBootState.UNVERIFIED
        } else {
          verifiedBootState
        }
      }
      VerifiedBootState.UNVERIFIED -> VerifiedBootState.UNVERIFIED
      VerifiedBootState.FAILED -> VerifiedBootState.FAILED
    }
  }

  internal companion object {
    fun from(rootOfTrust: ASN1Sequence, logFn: (String) -> Unit = { _ -> }): RootOfTrust {
      require(rootOfTrust.size() == 3 || rootOfTrust.size() == 4)
      val verifiedBootState = rootOfTrust.getObjectAt(2).toEnumerated()
      return RootOfTrust(
        verifiedBootKey = rootOfTrust.getObjectAt(0).toByteString(),
        deviceLocked = rootOfTrust.getObjectAt(1).toBoolean(logFn),
        VerifiedBootState.from(verifiedBootState, logFn),
        verifiedBootHash =
          if (rootOfTrust.size() > 3) rootOfTrust.getObjectAt(3).toByteString() else null,
      )
    }
  }
}

/**
 * Representation of the VerifiedBootState enum contained within [RootOfTrust].
 *
 * @see
 *   https://source.android.com/docs/security/features/keystore/attestation#verifiedbootstate-values
 */
enum class VerifiedBootState(val value: Int) {
  VERIFIED(0),
  SELF_SIGNED(1),
  UNVERIFIED(2),
  FAILED(3);

  fun toAsn1(): ASN1Enumerated = ASN1Enumerated(value)

  companion object {
    /**
     * Returns the [VerifiedBootState] enum for the given [ASN1Enumerated] value.
     *
     * @param value The [ASN1Enumerated] value to convert.
     * @param logFn The function to call if the value is unknown.
     * @return The [VerifiedBootState] enum for the given value, or [FAILED] if the value is
     *   unknown.
     */
    fun from(value: ASN1Enumerated, logFn: (String) -> Unit = { _ -> }): VerifiedBootState {
      var state = entries.firstOrNull { it.value.toBigInteger() == value.value }
      if (state == null) {
        logFn("unknown VerifiedBootState: ${value.value.toString()}")
        state = FAILED
      }
      return state
    }
  }
}

private fun ASN1Encodable.toAttestationApplicationId(
  inputLimits: InputLimits = InputLimits()
): AttestationApplicationId {
  if (this !is ASN1OctetString) {
    throw ExtensionParsingException(
      "Object must be an ASN1OctetString, was ${this::class.simpleName}"
    )
  }
  return AttestationApplicationId.from(ASN1Sequence.getInstance(this.octets), inputLimits)
}

private fun ASN1Encodable.toAuthorizationList(
  logFn: (String) -> Unit,
  inputLimits: InputLimits = InputLimits(),
): AuthorizationList {
  if (this !is ASN1Sequence) {
    throw ExtensionParsingException("Object must be an ASN1Sequence, was ${this::class.simpleName}")
  }
  return AuthorizationList.from(this, logFn, inputLimits)
}

private fun ASN1Encodable.toBoolean(logFn: (String) -> Unit = { _ -> }): Boolean {
  if (this !is ASN1Boolean) {
    throw ExtensionParsingException("Must be an ASN1Boolean, was ${this::class.simpleName}")
  }
  if (this !== ASN1Boolean.TRUE && this !== ASN1Boolean.FALSE) {
    logFn("Non-DER encoded boolean in RootOfTrust.deviceLocked: ${this.encoded.last()}")
  }
  return this.isTrue
}

private fun ASN1Encodable.toByteArray(): ByteArray {
  if (this !is ASN1OctetString) {
    throw ExtensionParsingException("Must be an ASN1OctetString, was ${this::class.simpleName}")
  }
  return this.octets
}

private fun ASN1Encodable.toByteBuffer() = ByteBuffer.wrap(this.toByteArray())

private fun ASN1Encodable.toByteString() = ByteString.copyFrom(this.toByteArray())

private fun ASN1Encodable.toEnumerated(): ASN1Enumerated {
  if (this !is ASN1Enumerated) {
    throw ExtensionParsingException("Must be an ASN1Enumerated, was ${this::class.simpleName}")
  }
  return this
}

private fun ASN1Encodable.toInt(): BigInteger {
  if (this !is ASN1Integer) {
    throw ExtensionParsingException("Must be an ASN1Integer, was ${this::class.simpleName}")
  }
  return this.value
}

private fun ASN1Encodable.toPatchLevel(
  partitionName: String = "",
  logFn: (String) -> Unit = { _ -> },
): PatchLevel? = PatchLevel.from(this, partitionName, logFn)

private fun ASN1Encodable.toRootOfTrust(logFn: (String) -> Unit = { _ -> }): RootOfTrust {
  if (this !is ASN1Sequence) {
    throw ExtensionParsingException("Object must be an ASN1Sequence, was ${this::class.simpleName}")
  }
  return RootOfTrust.from(this, logFn)
}

private fun ASN1Encodable.toSecurityLevel(): SecurityLevel =
  SecurityLevel.values().firstOrNull { it.value.toBigInteger() == this.toEnumerated().value }
    ?: throw IllegalStateException("unknown value: ${this.toEnumerated().value}")

private fun ASN1Encodable.toOrigin(): Origin =
  Origin.values().firstOrNull { it.value.toBigInteger() == this.toInt() }
    ?: throw IllegalStateException("unknown value: ${this.toInt()}")

private inline fun <reified T> ASN1Encodable.toSet(): Set<T> {
  if (this !is ASN1Set) {
    throw ExtensionParsingException("Object must be an ASN1Set, was ${this::class.simpleName}")
  }
  return this.map {
      if (it !is T) {
        throw ExtensionParsingException(
          "Object must be a ${T::class.simpleName}, was ${it::class.simpleName}"
        )
      }
      it
    }
    .toSet()
}

private fun ASN1Encodable.toStr() =
  try {
    UTF_8.newDecoder()
      .onMalformedInput(CodingErrorAction.REPORT)
      .onUnmappableCharacter(CodingErrorAction.REPORT)
      .decode(this.toByteBuffer())
      .toString()
  } catch (e: CharacterCodingException) {
    throw ExtensionParsingException("error decoding ASN.1: ${e.message}", cause = e)
  }

private fun ASN1Encodable.toTaggedObject(tag: KeyMintTag) = DERTaggedObject(tag.value, this)

private fun BigInteger.toAsn1() = ASN1Integer(this)

private fun Boolean.toAsn1() = ASN1Boolean.getInstance(this)

private fun ByteString.toAsn1() = DEROctetString(this.toByteArray())

private fun Set<BigInteger>.toAsn1() = DERSet(this.map { it.toAsn1() }.toTypedArray())

private fun String.toAsn1() = DEROctetString(this.toByteArray(UTF_8))

fun cborDecode(data: ByteArray, inputLimits: InputLimits): DataItem {
  val bais = ByteArrayInputStream(data)
  val decoder = CborDecoder(bais)
  decoder.setMaxPreallocationSize(inputLimits.maxCborPreallocationSize)
  val dataItems = decoder.decode()
  if (dataItems.size != 1) {
    throw CborException(
      "Byte stream cannot be decoded properly. Expected 1 item, found ${dataItems.size}"
    )
  }
  return dataItems[0]
}

fun cborEncode(dataItem: DataItem): ByteArray {
  val baos = ByteArrayOutputStream()
  val encoder = CborEncoder(baos)
  encoder.encode(dataItem)
  return baos.toByteArray()
}

private fun BigInteger.toIntExact(): Int {
  if (bitLength() < Integer.SIZE) {
    return toInt()
  }
  throw CborException("BigInteger out of int range")
}

private fun BigInteger.toLongExact(): Long {
  if (bitLength() < java.lang.Long.SIZE) {
    return toLong()
  }
  throw CborException("BigInteger out of long range")
}

fun DataItem.asBigInteger(): BigInteger =
  when (this) {
    is UnsignedInteger -> value
    is NegativeInteger -> value
    else -> throw CborException("Expected a number, got $majorType")
  }

fun DataItem.asInteger(): Int = asBigInteger().toIntExact()

fun DataItem.asLong(): Long = asBigInteger().toLongExact()

fun Int.asDataItem() =
  when {
    this >= 0 -> UnsignedInteger(this.toLong())
    else -> NegativeInteger(this.toLong())
  }

fun String.asDataItem() = UnicodeString(this)

private fun DataItem.asMap(): CborModelMap {
  if (this.majorType != MajorType.MAP) {
    throw CborException("Expected a map, got ${this.majorType.name}")
  }
  @Suppress("UNCHECKED_CAST")
  return this as CborModelMap
}

fun DataItem.asUnicodeString(): UnicodeString {
  if (this.majorType != MajorType.UNICODE_STRING) {
    throw CborException("Expected a unicode string, got ${this.majorType.name}")
  }
  return this as UnicodeString
}

fun DataItem.asString(): String {
  return this.asUnicodeString().string
}

private fun Long.asUnsignedInteger() = co.nstant.`in`.cbor.model.UnsignedInteger(this)
