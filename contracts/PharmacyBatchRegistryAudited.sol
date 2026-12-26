// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @title PharmacyBatchRegistryAudited - Remediated version fixing audit findings F-01 to F-03
contract PharmacyBatchRegistryAudited is Ownable2Step, Pausable {
    mapping(address => bool) public isIssuer;
    uint256 public batchCount;

    struct MedicineBatch {
        bytes32 batchHash;
        string medicineName;
        uint256 expiryTimestamp;
        address issuer;
        uint256 issuedAt;
        bool recalled;
        bytes32 recallReasonHash;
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
    event BatchRecalled(string indexed batchId, address indexed by, bytes32 reasonHash);

    error NotIssuer();
    error ZeroAddress();
    error AlreadyIssuer();
    error IssuerNotFound();
    error EmptyBatchId();
    error EmptyMedicineName();
    error EmptyHash();
    error InvalidExpiry();
    error BatchAlreadyExists();
    error BatchNotFound();
    error BatchAlreadyRecalled();

    modifier onlyIssuer() {
        if (!isIssuer[msg.sender]) revert NotIssuer();
        _;
    }

    modifier onlyOwnerOrIssuer() {
        if (msg.sender != owner() && !isIssuer[msg.sender]) revert NotIssuer();
        _;
    }

    constructor(address initialOwner) Ownable(initialOwner) {}

    /// @notice Pause all write operations during an incident (F-01 fix).
    function pause() external onlyOwner {
        _pause();
    }

    /// @notice Resume write operations after remediation (F-01 fix).
    function unpause() external onlyOwner {
        _unpause();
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
    ) external onlyIssuer whenNotPaused {
        if (bytes(batchId).length == 0) revert EmptyBatchId();
        if (bytes(medicineName).length == 0) revert EmptyMedicineName();
        if (batchHash == bytes32(0)) revert EmptyHash();
        // solhint-disable-next-line not-rely-on-time
        if (expiryTimestamp <= block.timestamp) revert InvalidExpiry();
        if (batches[batchId].exists) revert BatchAlreadyExists();

        batches[batchId] = MedicineBatch({
            batchHash: batchHash,
            medicineName: medicineName,
            expiryTimestamp: expiryTimestamp,
            issuer: msg.sender,
            // solhint-disable-next-line not-rely-on-time
            issuedAt: block.timestamp,
            recalled: false,
            recallReasonHash: bytes32(0),
            exists: true
        });
        batchCount += 1;

        emit BatchRegistered(batchId, batchHash, medicineName, expiryTimestamp, msg.sender);
    }

    /// @notice Recall a batch with an auditable reason hash (F-03 fix).
    function recallBatch(string calldata batchId, bytes32 reasonHash)
        external
        onlyOwnerOrIssuer
        whenNotPaused
    {
        if (reasonHash == bytes32(0)) revert EmptyHash();
        MedicineBatch storage batch = batches[batchId];
        if (!batch.exists) revert BatchNotFound();
        if (batch.recalled) revert BatchAlreadyRecalled();

        batch.recalled = true;
        batch.recallReasonHash = reasonHash;
        emit BatchRecalled(batchId, msg.sender, reasonHash);
    }

    function verifyBatch(string calldata batchId, bytes32 batchHash) external view returns (bool) {
        MedicineBatch storage batch = batches[batchId];
        if (!batch.exists) return false;
        if (batch.recalled) return false;
        // solhint-disable-next-line not-rely-on-time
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
            bool recalled,
            bytes32 recallReasonHash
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
            batch.recalled,
            batch.recallReasonHash
        );
    }
}
