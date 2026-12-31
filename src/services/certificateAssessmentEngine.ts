
import type {
  CertificateMetadata,
  CertificateScenario,
  CertificateValidityResult,
} from "../types/certificate";

const MILLISECONDS_PER_DAY =
  24 * 60 * 60 * 1000;

export const DEFAULT_EXPIRATION_WARNING_DAYS = 30;


// ==========================================
// Validate certificate validity period
// ==========================================

export function assessCertificateValidity(
  certificate: CertificateMetadata,
  assessmentTime: string,
  warningDays: number =
    DEFAULT_EXPIRATION_WARNING_DAYS
): CertificateValidityResult {

  const { notBefore, notAfter } =
    certificate.validity;

  const startTime = Date.parse(notBefore);

  const endTime = Date.parse(notAfter);

  const currentTime =
    Date.parse(assessmentTime);

  const baseResult = {
    certificateId: certificate.id,
    notBefore,
    notAfter,
  };


  // Validate assessment policy

  if (
    !Number.isFinite(warningDays) ||
    warningDays < 0
  ) {
    throw new RangeError(
      "Expiration warning days must be non-negative."
    );
  }


  // Validate date metadata

  if (
    !Number.isFinite(startTime) ||
    !Number.isFinite(endTime) ||
    !Number.isFinite(currentTime) ||
    startTime > endTime
  ) {

    return {
      ...baseResult,
      status: "UNKNOWN",
      daysRemaining: null,
    };

  }


  // Calculate remaining validity

  const remainingMilliseconds =
    endTime - currentTime;

  const daysRemaining = Math.floor(
    remainingMilliseconds /
    MILLISECONDS_PER_DAY
  );


  // Certificate is not yet valid

  if (currentTime < startTime) {

    return {
      ...baseResult,
      status: "NOT_YET_VALID",
      daysRemaining,
    };

  }


  // Certificate has expired

  if (currentTime > endTime) {

    return {
      ...baseResult,
      status: "EXPIRED",
      daysRemaining,
    };

  }


  // Certificate is approaching expiration

  if (
    remainingMilliseconds <=
    warningDays * MILLISECONDS_PER_DAY
  ) {

    return {
      ...baseResult,
      status: "EXPIRING_SOON",
      daysRemaining,
    };

  }


  // Certificate is within validity period

  return {
    ...baseResult,
    status: "VALID",
    daysRemaining,
  };

}


// ==========================================
// Assess validity of all chain certificates
// ==========================================

export function assessChainValidity(
  scenario: CertificateScenario,
  warningDays: number =
    DEFAULT_EXPIRATION_WARNING_DAYS
): CertificateValidityResult[] {

  return scenario.chain.map(
    certificate =>
      assessCertificateValidity(
        certificate,
        scenario.assessmentTime,
        warningDays
      )
  );

}
