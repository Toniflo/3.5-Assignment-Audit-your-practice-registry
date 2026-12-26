// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title PharmacyBatchRegistry - Original version audited from Assignment 2.5
contract PharmacyBatchRegistry {
    address public owner;
    mapping(address => bool) public isIssuer;

    struct MedicineBatch {
        bytes32 batchHash;
        string medicineName;
        uint256 expiryTimestamp;
        address issuer;
        uint256 issuedAt;
        bool recalled;
        bool exists;
    }

    mapping(string => MedicineBatch) private batches;

    event IssuerAdded(address indexed issuer);
    event IssuerRemoved(address indexed issuer);
    event BatchRegistered(
        string indexed batchId,
        bytes32 batchHash,
        string medicineName,
        uint256 expiryTimestamp,
        address indexed issuer
    );
    event BatchRecalled(string indexed batchId, address indexed by);

    error NotOwner();
    error NotIssuer();
    error ZeroAddress();
    error AlreadyIssuer();
    error IssuerNotFound();
    error EmptyBatchId();
    error EmptyMedicineName();
    error InvalidExpiry();
    error BatchAlreadyExists();
    error BatchNotFound();
    error BatchAlreadyRecalled();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyIssuer() {
        if (!isIssuer[msg.sender]) revert NotIssuer();
        _;
    }

    modifier onlyOwnerOrIssuer() {
        if (msg.sender != owner && !isIssuer[msg.sender]) revert NotIssuer();
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function addIssuer(address issuer) external onlyOwner {
        if (issuer == address(0)) revert ZeroAddress();
        if (isIssuer[issuer]) revert AlreadyIssuer();
        isIssuer[issuer] = true;
        emit IssuerAdded(issuer);
    }

    function removeIssuer(address issuer) external onlyOwner {
        if (!isIssuer[issuer]) revert IssuerNotFound();
        isIssuer[issuer] = false;
        emit IssuerRemoved(issuer);
    }

    function registerBatch(
        string calldata batchId,
        bytes32 batchHash,
        string calldata medicineName,
        uint256 expiryTimestamp
    ) external onlyIssuer {
        if (bytes(batchId).length == 0) revert EmptyBatchId();
        if (bytes(medicineName).length == 0) revert EmptyMedicineName();
        if (expiryTimestamp <= block.timestamp) revert InvalidExpiry();
        if (batches[batchId].exists) revert BatchAlreadyExists();

        batches[batchId] = MedicineBatch({
            batchHash: batchHash,
            medicineName: medicineName,
            expiryTimestamp: expiryTimestamp,
            issuer: msg.sender,
            issuedAt: block.timestamp,
            recalled: false,
            exists: true
        });

        emit BatchRegistered(batchId, batchHash, medicineName, expiryTimestamp, msg.sender);
    }

    function recallBatch(string calldata batchId) external onlyOwnerOrIssuer {
        MedicineBatch storage batch = batches[batchId];
        if (!batch.exists) revert BatchNotFound();
        if (batch.recalled) revert BatchAlreadyRecalled();

        batch.recalled = true;
        emit BatchRecalled(batchId, msg.sender);
    }

    function verifyBatch(string calldata batchId, bytes32 batchHash) external view returns (bool) {
        MedicineBatch storage batch = batches[batchId];
        if (!batch.exists) return false;
        if (batch.recalled) return false;
        if (block.timestamp > batch.expiryTimestamp) return false;
        return batch.batchHash == batchHash;
    }

    function getBatch(string calldata batchId)
        external
        view
        returns (
            bytes32 batchHash,
            string memory medicineName,
            uint256 expiryTimestamp,
            address issuer,
            uint256 issuedAt,
            bool recalled
        )
    {
        MedicineBatch storage batch = batches[batchId];
        if (!batch.exists) revert BatchNotFound();
        return (
            batch.batchHash,
            batch.medicineName,
            batch.expiryTimestamp,
            batch.issuer,
            batch.issuedAt,
            batch.recalled
        );
    }
}
