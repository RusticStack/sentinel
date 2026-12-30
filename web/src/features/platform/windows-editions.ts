export const KEY_PATH = "/api/v1/admin/windows/key";
/** What is typed before the key is stored or removed. */
export const KEY_NAME = "windows";

/** `ServerDatacenter` is Windows Server Datacenter. */
export const editionName = (edition: string) => `Windows Server ${edition.replace(/^Server/, "")}`;

/** As it is printed: five groups of five. */
export const isKey = (text: string) => /^[a-z0-9]{5}(-[a-z0-9]{5}){4}$/i.test(text.trim());
