import { describe, expect, it } from "vitest";
import {
  validatePublicRedirectChain,
  validatePublicResponseMetadata,
  validateResolvedPublicAddresses,
} from "../src/competitor-intelligence/network-policy.js";

describe("V1.19 public collector network policy", () => {
  it("allows only public IPv4 DNS answers and fails closed on private or IPv6", () => {
    expect(validateResolvedPublicAddresses(["8.8.8.8"])).toMatchObject({ status: "ALLOW" });
    expect(validateResolvedPublicAddresses(["8.8.8.8", "127.0.0.1"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["2001:4860:4860::8888"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["192.0.0.8"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["192.88.99.1"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses([])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["8.8.8.8", "8.8.8.8"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["8.8.8.999"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["169.254.1.1"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["100.64.0.1"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["192.168.1.1"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["198.51.100.10"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(["203.0.113.10"])).toMatchObject({ status: "BLOCK" });
    expect(validateResolvedPublicAddresses(Array(33).fill( "8.8.8.8").map((ip, i) => i === 0 ? ip : `8.8.4.${i}`)))
      .toMatchObject({ status: "BLOCK" });
  });

  it("allows same-host redirects and blocks cross-host or HTTPS downgrade", () => {
    expect(validatePublicRedirectChain("https://example.com/", [
      { fromUrl: "https://example.com/", toUrl: "https://example.com/about" },
    ])).toMatchObject({ status: "ALLOW" });
    expect(validatePublicRedirectChain("https://example.com/", [
      { fromUrl: "https://example.com/", toUrl: "https://other.test/" },
    ])).toMatchObject({ status: "BLOCK" });
    expect(validatePublicRedirectChain("https://example.com/", [
      { fromUrl: "https://example.com/", toUrl: "http://example.com/" },
    ])).toMatchObject({ status: "BLOCK" });
  });

  it("blocks broken or excessive redirect chains", () => {
    expect(validatePublicRedirectChain("https://example.com/", [
      { fromUrl: "https://wrong.test/", toUrl: "https://example.com/next" },
    ])).toMatchObject({ status: "BLOCK" });
    expect(validatePublicRedirectChain("https://example.com/", Array(6).fill({
      fromUrl: "https://example.com/", toUrl: "https://example.com/next",
    }))).toMatchObject({ status: "BLOCK" });
  });

  it("enforces response status, elapsed time, bytes and content type", () => {
    expect(validatePublicResponseMetadata({ statusCode: 200, contentLength: 100, contentType: "text/html", elapsedMs: 100 }))
      .toMatchObject({ status: "ALLOW" });
    expect(validatePublicResponseMetadata({ statusCode: 200, contentLength: 2000000, elapsedMs: 100 }))
      .toMatchObject({ status: "BLOCK" });
    expect(validatePublicResponseMetadata({ statusCode: 200, contentType: "image/png", elapsedMs: 100 }))
      .toMatchObject({ status: "BLOCK" });
    expect(validatePublicResponseMetadata({ statusCode: 500, elapsedMs: 100 }))
      .toMatchObject({ status: "BLOCK" });
  });
});
