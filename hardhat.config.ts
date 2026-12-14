import { HardhatUserConfig } from "hardhat/config";
import "@nomicfoundation/hardhat-ethers";
import "dotenv/config";

const privateKey =
  process.env.RELAYER_PRIVATE_KEY || process.env.BLOCKCHAIN_PRIVATE_KEY || "";
const accounts = privateKey ? [privateKey] : [];

const arbitrumOneRpc =
  process.env.QUICKNODE_RPC_URL ||
  process.env.ARBITRUM_ONE_RPC_URL ||
  process.env.ARBITRUM_RPC_URL ||
  "https://arb1.arbitrum.io/rpc";

const arbitrumSepoliaRpc =
  process.env.ARBITRUM_SEPOLIA_RPC_URL ||
  "https://sepolia-rollup.arbitrum.io/rpc";

const config: HardhatUserConfig = {
  solidity: {
    version: "0.8.20",
    settings: {
      optimizer: { enabled: true, runs: 200 },
      viaIR: true,
    },
  },
  networks: {
    arbitrumOne: {
      url: arbitrumOneRpc,
      chainId: 42161,
      accounts,
    },
    arbitrumSepolia: {
      url: arbitrumSepoliaRpc,
      chainId: 421614,
      accounts,
    },
  },
};

export default config;
