"use client";

import { useParams } from "next/navigation";
import { PlanView } from "@/components/PlanView";

export default function PlanPage() {
  const { assetId } = useParams<{ assetId: string }>();
  return <PlanView assetId={assetId} />;
}
