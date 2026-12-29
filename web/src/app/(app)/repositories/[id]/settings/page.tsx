import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { ReasonKeeper } from "@/features/organization/reason";
import { RepositorySettings } from "@/features/organization/repository-settings";
import { standing } from "@/server/organizations";
import { repositoryOf } from "@/server/repositories";

export const metadata: Metadata = { title: "Settings" };

export default async function RepositorySettingsPage({ params }: PageProps<"/repositories/[id]/settings">) {
  const { id } = await params;
  const found = await repositoryOf(id);
  // The frame has said so.
  if (!found.ok) return null;
  const { tenant, name } = found.value.repository;
  const { admin, outside } = await standing(tenant);
  if (!admin) notFound();
  return (
    <ReasonKeeper key={tenant} slug={tenant} needed={outside}>
      <RepositorySettings id={id} slug={tenant} name={name} />
    </ReasonKeeper>
  );
}
