export const CONFIG = Object.freeze({
  DB_NAME: "sentinel-ai-forensics",
  DB_VERSION: 1,
  GOOGLE_CLIENT_ID: "", // Configure o Client ID Web do Google Cloud Console.
  BUSINESS_HOURS: [8, 19],
  BRUTE_FORCE_WINDOW_MIN: 10,
  BRUTE_FORCE_THRESHOLD: 4,
  KNOWN_USERS: ["admin", "svc-backup", "system", "root"],
  MAX_FILE_BYTES: 5 * 1024 * 1024
});
