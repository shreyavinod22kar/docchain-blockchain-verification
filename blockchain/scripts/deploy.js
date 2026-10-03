const { ethers } = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
  const F = await ethers.getContractFactory("DocumentRegistry");
  const c = await F.deploy();
  await c.waitForDeployment();
  const address = await c.getAddress();
  console.log("Deployed at:", address);

  const artifact = require("../artifacts/contracts/DocumentRegistry.sol/DocumentRegistry.json");
  const backendDir = path.join(__dirname, "../../backend");
  fs.mkdirSync(backendDir, { recursive: true });
  fs.writeFileSync(
    path.join(backendDir, "contract.json"),
    JSON.stringify({ address, abi: artifact.abi }, null, 2)
  );
  console.log("contract.json saved in backend folder");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});