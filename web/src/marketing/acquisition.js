
const CONSENT_KEY = "estamppro_analytics_consent_v2";
const SOURCE_KEY = "estamppro_acquisition_source_v1";

const REGISTER_URL =
  "https://app.estamppro.com/?auth=register&fresh=1";

function hasAnalyticsConsent() {
  try {
    return window.localStorage.getItem(CONSENT_KEY) === "accepted";
  } catch {
    return false;
  }
}

function sanitizeSource(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "")
    .slice(0, 80);
}

export function captureAcquisitionSource() {
  if (!hasAnalyticsConsent()) {
    try {
      window.sessionStorage.removeItem(SOURCE_KEY);
    } catch {
      // Storage unavailable.
    }

    return "";
  }

  const params = new URLSearchParams(window.location.search);

  const explicitSource = sanitizeSource(params.get("src"));
  const utmSource = sanitizeSource(params.get("utm_source"));
  const utmMedium = sanitizeSource(params.get("utm_medium"));

  let source = "";

  if (utmSource === "meta" && utmMedium === "paid_social") {
    source = "meta_paid_social";
  } else if (explicitSource) {
    source = explicitSource;
  } else if (utmSource && utmMedium) {
    source = sanitizeSource(`${utmSource}_${utmMedium}`);
  }

  if (!source) {
    try {
      source = sanitizeSource(
        window.sessionStorage.getItem(SOURCE_KEY)
      );
    } catch {
      // Storage unavailable.
    }
  }

  if (!source && document.referrer) {
    try {
      const host = new URL(document.referrer).hostname;

      if (
        host === "facebook.com" ||
        host.endsWith(".facebook.com")
      ) {
        source = "facebook_referral";
      } else if (
        host === "instagram.com" ||
        host.endsWith(".instagram.com")
      ) {
        source = "instagram_referral";
      } else if (
        host === "google.com" ||
        host.endsWith(".google.com")
      ) {
        source = "google_referral";
      }
    } catch {
      // Invalid referrer.
    }
  }

  if (source) {
    try {
      window.sessionStorage.setItem(SOURCE_KEY, source);
    } catch {
      // Storage unavailable.
    }
  }

  return source;
}

export function getRegistrationUrl() {
  const source = captureAcquisitionSource();

  return source
    ? `${REGISTER_URL}&src=${encodeURIComponent(source)}`
    : REGISTER_URL;
}
