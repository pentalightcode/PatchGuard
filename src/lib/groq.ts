import { z } from "zod";

const GROQ_CHAT_COMPLETIONS_URL =
  "https://api.groq.com/openai/v1/chat/completions";

export const GROQ_MODEL_CASCADE = [
  "openai/gpt-oss-120b",
  "qwen/qwen3.8-27b",
  "openai/gpt-oss-20b",
] as const;

export const GROQ_PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m";

export interface GroqStructuredResult<T> {
  data: T;
  modelUsed: string;
  usedFallbackModel: boolean;
  durationMs: number;
}

interface GroqChatResponse {
  choices?: Array<{
    message?: {
      content?: string | null;
    };
  }>;
  error?: {
    message?: string;
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

/**
 * Extracts valid JSON from LLM output, stripping <think> blocks or markdown fences if present.
 */
export function extractJsonObject(raw: string): unknown {
  let cleaned = raw
    .replace(/<think>[\s\S]*?<\/think>/gi, "")
    .trim();

  const fenceMatch = /```(?:json)?\s*([\s\S]*?)```/i.exec(cleaned);
  if (fenceMatch?.[1]) {
    cleaned = fenceMatch[1].trim();
  }

  try {
    return JSON.parse(cleaned);
  } catch {
    // Fallback: find outermost JSON object or array
    const firstBrace = cleaned.indexOf("{");
    const lastBrace = cleaned.lastIndexOf("}");
    if (firstBrace !== -1 && lastBrace > firstBrace) {
      return JSON.parse(cleaned.slice(firstBrace, lastBrace + 1));
    }
    throw new Error("Model output did not contain a valid JSON object.");
  }
}

async function requestGroqCompletion(
  apiKey: string,
  model: string,
  systemPrompt: string,
  userPrompt: string,
  temperature: number,
  maxTokens: number,
  useJsonFormat: boolean
): Promise<Response> {
  const body: Record<string, unknown> = {
    model,
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt },
    ],
    temperature,
    max_tokens: maxTokens,
  };

  // Cap reasoning overhead so Groq models respond fast and stay well under 8k TPM
  if (model.startsWith("openai/gpt-oss")) {
    body.reasoning_effort = "low";
  } else if (model.startsWith("qwen/qwen3")) {
    body.reasoning_effort = "none";
  }

  if (useJsonFormat) {
    body.response_format = { type: "json_object" };
  }

  return fetch(GROQ_CHAT_COMPLETIONS_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(12_000),
  });
}

/**
 * Executes a structured JSON completion against Groq with:
 * - Exponential backoff retry on 429/503
 * - Automatic model cascade fallback (gpt-oss-120b -> qwen3.8-27b -> gpt-oss-20b)
 * - Strict Zod schema validation
 */
export async function callGroqStructured<T>(options: {
  systemPrompt: string;
  userPrompt: string;
  schema: z.ZodType<T>;
  temperature?: number;
  maxTokens?: number;
}): Promise<GroqStructuredResult<T>> {
  const apiKey = process.env.GROQ_API_KEY?.trim();
  if (!apiKey) {
    throw new Error("GROQ_API_KEY is not configured on the server.");
  }

  const startedAt = Date.now();
  const temperature = options.temperature ?? 0.15;
  const maxTokens = options.maxTokens ?? 2600;
  let lastError: Error = new Error("All Groq models failed.");

  for (let modelIdx = 0; modelIdx < GROQ_MODEL_CASCADE.length; modelIdx++) {
    const model = GROQ_MODEL_CASCADE[modelIdx];
    const maxAttempts = 2;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        let res = await requestGroqCompletion(
          apiKey,
          model,
          options.systemPrompt,
          options.userPrompt,
          temperature,
          maxTokens,
          true
        );

        // If a model rejects response_format json_object with 400, retry once without it
        if (res.status === 400) {
          const errPreview = await res.text().catch(() => "");
          if (/json_validate_failed|response_format/i.test(errPreview)) {
            res = await requestGroqCompletion(
              apiKey,
              model,
              options.systemPrompt,
              options.userPrompt,
              temperature,
              maxTokens,
              false
            );
          } else {
            lastError = new Error(
              `Groq ${model} failed with HTTP 400: ${errPreview.slice(0, 160)}`
            );
            break;
          }
        }

        if (isRetryableStatus(res.status)) {
          lastError = new Error(`Groq ${model} returned HTTP ${res.status}`);
          // On 429 (per-model TPM/RPM bucket), failover immediately to next model in cascade
          // unless Retry-After is tiny (<= 1s).
          if (res.status === 429) {
            const retryAfterSec = Number(res.headers.get("retry-after") ?? "");
            if (
              attempt < maxAttempts &&
              !Number.isNaN(retryAfterSec) &&
              retryAfterSec > 0 &&
              retryAfterSec <= 1
            ) {
              await sleep(retryAfterSec * 1000 + 100);
              continue;
            }
            break;
          }
          if (attempt < maxAttempts) {
            const backoffMs = 350 * Math.pow(2, attempt - 1) + Math.floor(Math.random() * 150);
            await sleep(backoffMs);
            continue;
          }
          break;
        }

        if (!res.ok) {
          const errText = await res.text().catch(() => "");
          lastError = new Error(
            `Groq ${model} failed with HTTP ${res.status}: ${errText.slice(0, 160)}`
          );
          break;
        }

        const payload = (await res.json()) as GroqChatResponse;
        const content = payload.choices?.[0]?.message?.content;
        if (!content) {
          lastError = new Error(`Groq ${model} returned empty content.`);
          break;
        }

        const parsedJson = extractJsonObject(content);
        const validated = options.schema.safeParse(parsedJson);
        if (!validated.success) {
          lastError = new Error(
            `Groq ${model} JSON failed schema validation: ${validated.error.issues
              .slice(0, 3)
              .map((i) => `${i.path.join(".")}: ${i.message}`)
              .join("; ")}`
          );
          break;
        }

        return {
          data: validated.data,
          modelUsed: model,
          usedFallbackModel: modelIdx > 0,
          durationMs: Date.now() - startedAt,
        };
      } catch (err) {
        lastError =
          err instanceof Error ? err : new Error("Unknown Groq request error");
        if (attempt < maxAttempts) {
          await sleep(400 * attempt);
          continue;
        }
      }
    }
  }

  throw lastError;
}

/**
 * Lightweight anti-prompt-injection classification using Groq Prompt Guard 2 (86M).
 * Non-blocking: returns null on timeout/rate-limit so main audit continues safely.
 */
export async function checkWithGroqPromptGuard(
  sampleText: string
): Promise<{ flagged: boolean; rawScore?: string } | null> {
  const apiKey = process.env.GROQ_API_KEY?.trim();
  if (!apiKey || !sampleText.trim()) return null;

  try {
    const res = await fetch(GROQ_CHAT_COMPLETIONS_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: GROQ_PROMPT_GUARD_MODEL,
        messages: [{ role: "user", content: sampleText.slice(0, 1800) }],
        temperature: 0,
        max_tokens: 32,
      }),
      signal: AbortSignal.timeout(3500),
    });

    if (!res.ok) return null;
    const payload = (await res.json()) as GroqChatResponse;
    const raw = payload.choices?.[0]?.message?.content?.trim() ?? "";
    const numeric = Number(raw);
    if (!Number.isNaN(numeric)) {
      return { flagged: numeric >= 0.5, rawScore: raw };
    }
    const flagged = /jailbreak|injection|unsafe|malicious/i.test(raw);
    return { flagged, rawScore: raw };
  } catch {
    return null;
  }
}
