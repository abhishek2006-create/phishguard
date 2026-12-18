
const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000/api";

export interface MLResult {
  status: string;
  algorithm?: string;
  prediction?: "legitimate" | "phishing" | string;
  phishing_probability?: number;
  threshold?: number;
  model_version?: string;
}

export interface DetectionReason {
  signal: string;
  points: number;
}

export interface ScanResult {
  id: number;
  original_url: string;
  normalized_url: string;
  domain: string;
  risk_score: number;
  risk_level: string;
  is_suspicious: boolean;
  reasons: DetectionReason[];
  features: Record<string, unknown>;
  ml: MLResult | null;
  detection_method: string;
  disclaimer: string;
  created_at: string;
}

export interface HistoryItem {
  id: number;
  url: string;
  domain: string;
  risk_score: number;
  risk_level: string;
  is_suspicious: boolean;
  reasons: DetectionReason[];
  ml: MLResult | null;
  created_at: string;
}

export interface HistoryResponse {
  items: HistoryItem[];
  limit: number;
  offset: number;
}

export interface DashboardStats {
  total_checks: number;
  suspicious_checks: number;
  high_risk_checks: number;
  low_or_medium_checks: number;
}

async function request<T>(
  endpoint: string,
  options?: RequestInit,
): Promise<T> {
  let response: Response;

  try {
    response = await fetch(`${API_BASE_URL}${endpoint}`, options);
  } catch {
    throw new Error(
      "Cannot connect to the PhishGuard API. Make sure the backend is running.",
    );
  }

  if (!response.ok) {
    let message = `API request failed (${response.status}).`;

    try {
      const data = await response.json();
      if (typeof data.detail === "string") {
        message = data.detail;
      }
    } catch {
      // Keep the default error message.
    }

    throw new Error(message);
  }

  return response.json() as Promise<T>;
}

export function scanUrl(url: string): Promise<ScanResult> {
  return request<ScanResult>("/check-url", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ url }),
  });
}

export function getHistory(
  limit = 10,
  offset = 0,
): Promise<HistoryResponse> {
  return request<HistoryResponse>(
    `/history?limit=${limit}&offset=${offset}`,
  );
}

export function getStats(): Promise<DashboardStats> {
  return request<DashboardStats>("/stats");
}
