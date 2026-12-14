import { ethers, network } from "hardhat";

async function deployOne(name: string, args: unknown[] = []): Promise<string> {
  const Factory = await ethers.getContractFactory(name);
  const contract = await Factory.deploy(...args);
  await contract.waitForDeployment();
  const addr = await contract.getAddress();
  console.log(`${name}=${addr}`);
  return addr;
}

async function main() {
  const [deployer] = await ethers.getSigners();
  if (!deployer) {
    throw new Error("Missing RELAYER_PRIVATE_KEY or BLOCKCHAIN_PRIVATE_KEY in environment.");
  }

  const balance = await ethers.provider.getBalance(deployer.address);
  console.log(`Network:  ${network.name}`);
  console.log(`Deployer: ${deployer.address}`);
  console.log(`Balance:  ${ethers.formatEther(balance)} ETH`);
  if (balance === 0n) {
    throw new Error(`Deployer ${deployer.address} has 0 ETH on ${network.name}.`);
  }

  console.log("==================================================");
  const initialOwner = process.env.INITIAL_OWNER_ADDRESS || deployer.address;
  const trustRegistry = await deployOne("GrowhazTrustRegistry", [initialOwner]);
  const provenanceRegistry = await deployOne("ProvenanceRegistry");
  const timelineLogger = await deployOne("TimelineLogger");
  const authRegistry = await deployOne("AuthorizationRegistry");
  const docStatusTracker = await deployOne("DocumentStatusTracker");
  const processManager = await deployOne("ProcessManager", [
    timelineLogger,
    authRegistry,
    docStatusTracker,
  ]);
  const stepManager = await deployOne("StepManager", [timelineLogger, authRegistry]);
  const documentRegistry = await deployOne("DocumentRegistry");
  const merkleDocumentRegistry = await deployOne("MerkleDocumentRegistry");
  const documentAccessControl = await deployOne("DocumentAccessControl");
  const userRegistry = await deployOne("UserRegistry");

  // Authorize ProcessManager and StepManager on TimelineLogger
  const timeline = await ethers.getContractAt("TimelineLogger", timelineLogger);
  await (await timeline.setWriter(processManager, true)).wait();
  await (await timeline.setWriter(stepManager, true)).wait();

  console.log("==================================================");
  console.log(`TRUST_REGISTRY_ADDRESS=${trustRegistry}`);
  console.log(`VITE_PROVENANCE_REGISTRY_ADDRESS=${provenanceRegistry}`);
  console.log(`VITE_TIMELINE_LOGGER_ADDRESS=${timelineLogger}`);
  console.log(`VITE_AUTHORIZATION_REGISTRY_ADDRESS=${authRegistry}`);
  console.log(`VITE_DOCUMENT_STATUS_TRACKER_ADDRESS=${docStatusTracker}`);
  console.log(`VITE_PROCESS_MANAGER_ADDRESS=${processManager}`);
  console.log(`VITE_STEP_MANAGER_ADDRESS=${stepManager}`);
  console.log(`VITE_DOCUMENT_REGISTRY_ADDRESS=${documentRegistry}`);
  console.log(`VITE_MERKLE_REGISTRY_ADDRESS=${merkleDocumentRegistry}`);
  console.log(`VITE_DOCUMENT_ACCESS_CONTROL_V2_ADDRESS=${documentAccessControl}`);
  console.log(`VITE_USER_REGISTRY_ADDRESS=${userRegistry}`);
  console.log("==================================================");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
