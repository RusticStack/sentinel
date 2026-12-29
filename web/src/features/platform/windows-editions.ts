export const KEY_PATH = "/api/v1/admin/windows/key";

/** `ServerDatacenter` is Windows Server Datacenter. */
export const editionName = (edition: string) => `Windows Server ${edition.replace(/^Server/, "")}`;

/** As it is printed: five groups of five. */
export const isKey = (text: string) => /^[a-z0-9]{5}(-[a-z0-9]{5}){4}$/i.test(text.trim());
