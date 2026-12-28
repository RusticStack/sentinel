/**
 * Joins class names. It does not settle conflicts, because the library that does would be a third of the script a page
 * may load: a part's look comes from its variants, and `className` adds what the part leaves open. Where a class has to
 * beat the part's own, say so: `w-32!`.
 */
export { cx as cn } from "class-variance-authority";
