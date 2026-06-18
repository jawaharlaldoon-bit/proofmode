import type { EvidenceRow } from "./types";

const redactEmail = (value: string) =>
  value.replace(/([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, "$1***$2");

const redactAccessKey = (value: string) =>
  value.replace(/AKIA[0-9A-Z]{12,20}/g, "AKIA************");

const redactArnAccount = (value: string) =>
  value.replace(/arn:aws:iam::\d{12}:/g, "arn:aws:iam::************:");

const redactSensitiveRepo = (value: string) =>
  value.replace(/\b(payments|prod|infra|customer)-[A-Za-z0-9_-]+/gi, "$1-***");

const redactGitHubRepoSlug = (value: string) =>
  value.replace(/\b[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\b/g, "[repo]");

export function redactValue(value: string | number | boolean | null) {
  if (value === null) return "null";
  if (typeof value === "number") {
    const numeric = String(value);
    return /^\d{12}$/.test(numeric) ? "************" : value;
  }
  if (typeof value !== "string") return value;
  const withAccountIds = value.replace(/\b\d{12}\b/g, "************");
  return redactGitHubRepoSlug(redactSensitiveRepo(redactArnAccount(redactAccessKey(redactEmail(withAccountIds)))));
}

export function displayFields(row: EvidenceRow, redacted: boolean) {
  if (!redacted) return row.fields;
  return Object.fromEntries(
    Object.entries(row.fields).map(([key, value]) => [key, redactValue(value)]),
  );
}
