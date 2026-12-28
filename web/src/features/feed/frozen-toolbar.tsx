"use client";
import type { RunsFilter } from "@/lib/routes";
import { SearchField as Field } from "./search-field";

const nothing = () => {};
/** The toolbar over a list without rows, where typing has nothing to narrow. */
export const SearchField = ({ filter }: { filter: RunsFilter }) => <Field filter={filter} onType={nothing} />;
