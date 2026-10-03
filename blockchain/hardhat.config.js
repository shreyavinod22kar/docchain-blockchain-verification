require("@nomicfoundation/hardhat-toolbox");

module.exports = {
  solidity: "0.8.24",
  networks: {
    localhost: {
      url: "http://127.0.0.1:8545"
    },
    sepolia: {
      url: "https://eth-sepolia.g.alchemy.com/v2/alch_rmj9iBFpCH4vtjubTUIzi",
      accounts: ["0xd3b28d727f440c77c6efabecfb56dc71280d16a8bbde1c11b43cb8165724971e"]
    }
  }
};