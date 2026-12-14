import { ethers, network } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();
  if (!deployer) {
    throw new Error(
      "Missing RELAYER_PRIVATE_KEY or BLOCKCHAIN_PRIVATE_KEY in environment."
    );
  }

  const balance = await ethers.provider.getBalance(deployer.address);
  console.log(`Network:  ${network.name}`);
  console.log(`Deployer: ${deployer.address}`);
  console.log(`Balance:  ${ethers.formatEther(balance)} ETH`);

  if (balance === 0n) {
    throw new Error(
      `Deployer ${deployer.address} has 0 ETH on ${network.name}. Fund it with Arbitrum ETH first.`
    );
  }

  const initialOwner = process.env.INITIAL_OWNER_ADDRESS || deployer.address;
  const Factory = await ethers.getContractFactory("GrowhazTrustRegistry");
  const contract = await Factory.deploy(initialOwner);
  await contract.waitForDeployment();

  const address = await contract.getAddress();
  const deployTx = contract.deploymentTransaction();

  console.log("==================================================");
  console.log(`TRUST_REGISTRY_ADDRESS=${address}`);
  if (deployTx) console.log(`Deploy Tx Hash: ${deployTx.hash}`);
  console.log("==================================================");
  console.log("Next steps:");
  console.log(`1. Set TRUST_REGISTRY_ADDRESS=${address} in Render & Supabase secrets.`);
  console.log("2. Verify contract on https://arbiscan.io/verifyContract (Solidity 0.8.20, Optimizer 200, viaIR: true).");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
