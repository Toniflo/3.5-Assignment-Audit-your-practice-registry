const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("PharmacyBatchRegistryAudited (Audit Fixes)", function () {
  const HASH = ethers.keccak256(ethers.toUtf8Bytes("AMOX-500MG|LOT-01"));
  const REASON_HASH = ethers.keccak256(ethers.toUtf8Bytes("Contamination alert #42"));

  async function deployFixture() {
    const [owner, newOwner, issuer, other] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("PharmacyBatchRegistryAudited");
    const registry = await Factory.deploy(owner.address);
    await registry.waitForDeployment();
    const latest = await ethers.provider.getBlock("latest");
    const expiry = latest.timestamp + 365 * 24 * 3600;
    return { registry, owner, newOwner, issuer, other, expiry };
  }

  it("F-01: supports two-step ownership transfer (Ownable2Step)", async function () {
    const { registry, owner, newOwner } = await deployFixture();
    await registry.connect(owner).transferOwnership(newOwner.address);
    // Ownership has not changed yet until accepted
    expect(await registry.owner()).to.equal(owner.address);

    await registry.connect(newOwner).acceptOwnership();
    expect(await registry.owner()).to.equal(newOwner.address);
  });

  it("F-01: owner can pause and block registerBatch/recallBatch until unpaused", async function () {
    const { registry, owner, issuer, expiry } = await deployFixture();
    await registry.connect(owner).addIssuer(issuer.address);
    await registry.connect(owner).pause();

    await expect(
      registry.connect(issuer).registerBatch("B-1", HASH, "Amoxicillin", expiry)
    ).to.be.revertedWithCustomError(registry, "EnforcedPause");

    await registry.connect(owner).unpause();
    await expect(
      registry.connect(issuer).registerBatch("B-1", HASH, "Amoxicillin", expiry)
    ).to.emit(registry, "BatchRegistered");
  });

  it("F-02: rejects empty (zero) batchHash on registration", async function () {
    const { registry, owner, issuer, expiry } = await deployFixture();
    await registry.connect(owner).addIssuer(issuer.address);

    await expect(
      registry.connect(issuer).registerBatch("B-ZERO", ethers.ZeroHash, "Paracetamol", expiry)
    ).to.be.revertedWithCustomError(registry, "EmptyHash");
  });

  it("F-03: tracks batchCount and records recallReasonHash", async function () {
    const { registry, owner, issuer, expiry } = await deployFixture();
    await registry.connect(owner).addIssuer(issuer.address);
    await registry.connect(issuer).registerBatch("B-10", HASH, "Cefixime", expiry);
    expect(await registry.batchCount()).to.equal(1n);

    await expect(registry.connect(issuer).recallBatch("B-10", ethers.ZeroHash))
      .to.be.revertedWithCustomError(registry, "EmptyHash");

    await expect(registry.connect(issuer).recallBatch("B-10", REASON_HASH))
      .to.emit(registry, "BatchRecalled")
      .withArgs("B-10", issuer.address, REASON_HASH);

    const rec = await registry.getBatch("B-10");
    expect(rec.recalled).to.equal(true);
    expect(rec.recallReasonHash).to.equal(REASON_HASH);
    expect(await registry.verifyBatch("B-10", HASH)).to.equal(false);
  });

  it("blocks unauthorized callers from pausing or managing issuers", async function () {
    const { registry, other, issuer } = await deployFixture();
    await expect(registry.connect(other).pause())
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount");
    await expect(registry.connect(other).addIssuer(issuer.address))
      .to.be.revertedWithCustomError(registry, "OwnableUnauthorizedAccount");
  });
});
