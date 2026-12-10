import {createClient} from "./client";

/** The page is served by kubeseek-server, so the API is on the same origin. */
export const api = createClient("api/v1/");
export {ApiError} from "./client";
export type * from "./client";
