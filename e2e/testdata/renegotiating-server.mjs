// A TLS 1.2 server that asks for the client certificate by renegotiation, after it has read the path. Go's own server
// cannot do that. Prints one JSON line for each request it receives.
import tls from "node:tls";
import fs from "node:fs";

const [certFile, keyFile, caFile] = process.argv.slice(2);
const options = { cert: fs.readFileSync(certFile), key: fs.readFileSync(keyFile), ca: fs.readFileSync(caFile), maxVersion: "TLSv1.2", minVersion: "TLSv1.2" };

const server = tls.createServer(options, (socket) => {
  let input = "";
  const read = (chunk) => {
    input += chunk.toString("latin1");
    const end = input.indexOf("\r\n\r\n");
    if (end < 0) return;
    const head = input.slice(0, end);
    input = input.slice(end + 4);
    const [method, uri] = head.split(" ");
    const answer = (status, body) => socket.write(`HTTP/1.1 ${status} x\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\n\r\n${body}`);
    const report = (certificate) => console.log(JSON.stringify({ event: "request", method, uri, head, certificate, port: socket.remotePort }));
    const known = () => {
      const peer = socket.getPeerCertificate();
      return peer && peer.serialNumber ? { serial: BigInt("0x" + peer.serialNumber).toString(), trusted: socket.authorizationError == null && socket.authorized !== false } : null;
    };
    if (socket.asked) {
      report(known());
      answer(200, '{"transactions":[]}');
      return;
    }
    socket.asked = true;
    socket.renegotiate({ requestCert: true, rejectUnauthorized: true }, (error) => {
      if (error) return;
      report(known());
      answer(200, '{"transactions":[]}');
    });
  };
  socket.on("data", read);
  socket.on("error", () => console.log(JSON.stringify({ event: "refused" })));
});
server.on("tlsClientError", () => {});
server.listen(0, "127.0.0.1", () => console.log(JSON.stringify({ event: "listening", port: server.address().port })));
