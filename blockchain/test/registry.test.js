const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("DocumentRegistry", () => {
  let reg, admin, other;
  const hash = ethers.keccak256(ethers.toUtf8Bytes("hello"));

  beforeEach(async () => {
    [admin, other] = await ethers.getSigners();
    const F = await ethers.getContractFactory("DocumentRegistry");
    reg = await F.deploy();
    await reg.waitForDeployment();
  });

  it("issues and verifies a document", async () => {
    await reg.issueDocument(hash, "DOC-1");
    const r = await reg.verifyDocument(hash);
    expect(r.exists).to.equal(true);
    expect(r.revoked).to.equal(false);
  });

  it("rejects duplicate hash", async () => {
    await reg.issueDocument(hash, "DOC-1");
    await expect(reg.issueDocument(hash, "DOC-2")).to.be.revertedWith("Document already registered");
  });

  it("blocks non-issuer", async () => {
    await expect(reg.connect(other).issueDocument(hash, "X")).to.be.revertedWith("Not an authorized issuer");
  });

  it("revokes a document", async () => {
    await reg.issueDocument(hash, "DOC-1");
    await reg.revokeDocument(hash);
    expect((await reg.verifyDocument(hash)).revoked).to.equal(true);
  });

  it("unknown hash returns exists=false", async () => {
    expect((await reg.verifyDocument(hash)).exists).to.equal(false);
  });
});