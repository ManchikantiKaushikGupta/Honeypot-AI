import { apiRequest } from "./client";
import type {
  CategoryDistributionItem,
  CategoryInfo,
  ClassificationResult,
  DeceptionEvent,
  MethodDistributionItem,
} from "@/types/api";

export function getClassificationCategories(
  signal?: AbortSignal
): Promise<CategoryInfo[]> {
  return apiRequest<CategoryInfo[]>("/classification/categories", { signal });
}

export function getClassificationDistribution(
  signal?: AbortSignal
): Promise<CategoryDistributionItem[]> {
  return apiRequest<CategoryDistributionItem[]>("/classification/distribution", {
    signal,
  });
}

export function getClassificationMethods(
  signal?: AbortSignal
): Promise<MethodDistributionItem[]> {
  return apiRequest<MethodDistributionItem[]>("/classification/methods", {
    signal,
  });
}

export function classifyCommand(command: string): Promise<ClassificationResult> {
  return apiRequest<ClassificationResult>("/classification/classify", {
    method: "POST",
    body: { command },
  });
}

export function getDeceptionAnalytics(
  signal?: AbortSignal
): Promise<DeceptionEvent[]> {
  return apiRequest<DeceptionEvent[]>("/deception/analytics", { signal });
}
