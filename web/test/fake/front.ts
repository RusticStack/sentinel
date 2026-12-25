/** The reverse proxy of a deployment, as small as it gets: the same path split as `examples/sentinel.nginx.conf`. */
import { createServer, request as send, type Server } from "node:http";

/** Which requests the controller answers itself. */
export const CONTROLLER = /^\/((api\/v1|oauth|auth\/github|\.well-known|dl|__fake)\/|(mcp|device)([?]|$))/;

export function front(ports: { controller: number; web: number }): Server {
  return createServer((request, response) => {
    const port = CONTROLLER.test(request.url!) ? ports.controller : ports.web;
    const upstream = send(
      {
        host: "127.0.0.1",
        port,
        method: request.method,
        path: request.url,
        headers: { ...request.headers, "x-forwarded-for": request.socket.remoteAddress ?? "", "x-forwarded-proto": "http" },
      },
      (answer) => {
        response.writeHead(answer.statusCode!, answer.headers);
        answer.pipe(response);
        // An answer that breaks off must not look like one that ended.
        answer.on("error", () => response.destroy());
      },
    );
    // A dead upstream looks to the browser like any broken connection.
    upstream.on("error", () => response.destroy());
    response.on("close", () => upstream.destroy());
    request.pipe(upstream);
  });
}
