// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract DocumentRegistry {
    address public admin;

    struct Document {
        address issuer;
        uint256 issuedAt;
        bool revoked;
        bool exists;
        string docId;
    }

    mapping(bytes32 => Document) private documents;
    mapping(address => bool) public isIssuer;

    event IssuerAdded(address indexed issuer);
    event IssuerRemoved(address indexed issuer);
    event DocumentIssued(bytes32 indexed hash, string docId, address indexed issuer, uint256 time);
    event DocumentRevoked(bytes32 indexed hash, address indexed by, uint256 time);

    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin");
        _;
    }

    modifier onlyIssuer() {
        require(isIssuer[msg.sender], "Not an authorized issuer");
        _;
    }

    constructor() {
        admin = msg.sender;
        isIssuer[msg.sender] = true;
    }

    function addIssuer(address _issuer) external onlyAdmin {
        isIssuer[_issuer] = true;
        emit IssuerAdded(_issuer);
    }

    function removeIssuer(address _issuer) external onlyAdmin {
        isIssuer[_issuer] = false;
        emit IssuerRemoved(_issuer);
    }

    function issueDocument(bytes32 _hash, string calldata _docId) external onlyIssuer {
        require(!documents[_hash].exists, "Document already registered");
        documents[_hash] = Document(msg.sender, block.timestamp, false, true, _docId);
        emit DocumentIssued(_hash, _docId, msg.sender, block.timestamp);
    }

    function revokeDocument(bytes32 _hash) external {
        Document storage d = documents[_hash];
        require(d.exists, "Document not found");
        require(msg.sender == d.issuer || msg.sender == admin, "Not allowed");
        require(!d.revoked, "Already revoked");
        d.revoked = true;
        emit DocumentRevoked(_hash, msg.sender, block.timestamp);
    }

    function verifyDocument(bytes32 _hash) external view returns (
        bool exists,
        bool revoked,
        address issuer,
        uint256 issuedAt,
        string memory docId
    ) {
        Document memory d = documents[_hash];
        return (d.exists, d.revoked, d.issuer, d.issuedAt, d.docId);
    }
}