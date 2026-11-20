// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC721Receiver {
    function onERC721Received(address operator, address from, uint256 tokenId, bytes calldata data)
        external returns (bytes4);
}

/// @notice Audit candidate. Represents a contractual withdrawal entitlement,
/// not title to the physical asset. Activation requires registrar entry and a
/// separate custodian acknowledgement.
contract AssetWithdrawalRight {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant CUSTODIAN_ROLE = keccak256("CUSTODIAN_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    struct Binding {
        bytes32 assetIdHash;
        bytes32 legalAgreementHash;
        bytes32 custodyRegisterHash;
        address beneficiary;
        address registrar;
        bool acknowledged;
        bool frozen;
        bool burned;
    }

    mapping(bytes32 => mapping(address => bool)) public hasRole;
    mapping(uint256 => Binding) public bindings;
    mapping(uint256 => address) private _owners;
    mapping(address => uint256) private _balances;
    mapping(uint256 => address) private _approvals;
    mapping(address => mapping(address => bool)) private _operatorApprovals;
    mapping(uint256 => bytes32) public redemptionAuthorizations;
    bool public paused;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);
    event EntitlementRegistered(uint256 indexed tokenId, bytes32 indexed assetIdHash, address beneficiary);
    event CustodianAcknowledged(uint256 indexed tokenId, bytes32 custodyRegisterHash);
    event EntitlementFrozen(uint256 indexed tokenId, bool frozen);
    event RedemptionAuthorized(uint256 indexed tokenId, address indexed owner, bytes32 evidenceHash);
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);
    event PausedSet(bool paused, address indexed sender);

    modifier onlyRole(bytes32 role) {
        require(hasRole[role][msg.sender], "missing role");
        _;
    }

    constructor(address admin) {
        require(admin != address(0), "zero admin");
        hasRole[ADMIN_ROLE][admin] = true;
    }

    function grantRole(bytes32 role, address account) external onlyRole(ADMIN_ROLE) {
        require(account != address(0), "zero account");
        hasRole[role][account] = true;
        emit RoleGranted(role, account, msg.sender);
    }

    function revokeRole(bytes32 role, address account) external onlyRole(ADMIN_ROLE) {
        hasRole[role][account] = false;
        emit RoleRevoked(role, account, msg.sender);
    }

    function setPaused(bool value) external onlyRole(PAUSER_ROLE) { paused = value; emit PausedSet(value, msg.sender); }

    function registerEntitlement(
        uint256 tokenId,
        bytes32 assetIdHash,
        bytes32 legalAgreementHash,
        bytes32 custodyRegisterHash,
        address beneficiary
    ) external onlyRole(REGISTRAR_ROLE) {
        require(bindings[tokenId].beneficiary == address(0), "already registered");
        require(assetIdHash != bytes32(0) && legalAgreementHash != bytes32(0), "missing legal binding");
        require(custodyRegisterHash != bytes32(0) && beneficiary != address(0), "missing custody binding");
        bindings[tokenId] = Binding(assetIdHash, legalAgreementHash, custodyRegisterHash, beneficiary, msg.sender, false, false, false);
        emit EntitlementRegistered(tokenId, assetIdHash, beneficiary);
    }

    function acknowledgeCustody(uint256 tokenId) external onlyRole(CUSTODIAN_ROLE) {
        Binding storage binding = bindings[tokenId];
        require(binding.beneficiary != address(0) && !binding.acknowledged && !binding.burned, "invalid entitlement");
        require(binding.registrar != msg.sender, "registrar/custodian segregation required");
        binding.acknowledged = true;
        _owners[tokenId] = binding.beneficiary;
        _balances[binding.beneficiary] += 1;
        emit CustodianAcknowledged(tokenId, binding.custodyRegisterHash);
        emit Transfer(address(0), binding.beneficiary, tokenId);
    }

    function setFrozen(uint256 tokenId, bool value) external {
        require(hasRole[PAUSER_ROLE][msg.sender] || hasRole[CUSTODIAN_ROLE][msg.sender], "missing role");
        require(_owners[tokenId] != address(0), "not active");
        bindings[tokenId].frozen = value;
        emit EntitlementFrozen(tokenId, value);
    }

    function authorizeRedemption(uint256 tokenId, bytes32 releaseEvidenceHash) external {
        require(!paused && !bindings[tokenId].frozen, "redemption disabled");
        require(releaseEvidenceHash != bytes32(0), "missing release evidence");
        address owner = ownerOf(tokenId);
        require(msg.sender == owner, "only current entitlement owner");
        redemptionAuthorizations[tokenId] = releaseEvidenceHash;
        emit RedemptionAuthorized(tokenId, owner, releaseEvidenceHash);
    }

    function burnAfterRedemption(uint256 tokenId, bytes32 releaseEvidenceHash) external onlyRole(CUSTODIAN_ROLE) {
        require(!paused && !bindings[tokenId].frozen, "redemption disabled");
        require(releaseEvidenceHash != bytes32(0) && redemptionAuthorizations[tokenId] == releaseEvidenceHash, "redemption not authorized by owner");
        address owner = ownerOf(tokenId);
        bindings[tokenId].burned = true;
        delete redemptionAuthorizations[tokenId];
        delete _approvals[tokenId];
        delete _owners[tokenId];
        _balances[owner] -= 1;
        emit Transfer(owner, address(0), tokenId);
    }

    function ownerOf(uint256 tokenId) public view returns (address) {
        address owner = _owners[tokenId];
        require(owner != address(0), "not minted");
        return owner;
    }

    function balanceOf(address owner) external view returns (uint256) {
        require(owner != address(0), "zero owner");
        return _balances[owner];
    }

    function approve(address approved, uint256 tokenId) external {
        address owner = ownerOf(tokenId);
        require(msg.sender == owner || _operatorApprovals[owner][msg.sender], "not authorized");
        _approvals[tokenId] = approved;
        emit Approval(owner, approved, tokenId);
    }

    function getApproved(uint256 tokenId) external view returns (address) { ownerOf(tokenId); return _approvals[tokenId]; }

    function setApprovalForAll(address operator, bool approved) external {
        require(operator != msg.sender, "self approval");
        _operatorApprovals[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function isApprovedForAll(address owner, address operator) external view returns (bool) {
        return _operatorApprovals[owner][operator];
    }

    function transferFrom(address from, address to, uint256 tokenId) public {
        require(!paused && !bindings[tokenId].frozen, "transfers disabled");
        address owner = ownerOf(tokenId);
        require(owner == from && to != address(0), "invalid transfer");
        require(msg.sender == owner || _approvals[tokenId] == msg.sender || _operatorApprovals[owner][msg.sender], "not authorized");
        delete _approvals[tokenId];
        delete redemptionAuthorizations[tokenId];
        _owners[tokenId] = to;
        bindings[tokenId].beneficiary = to;
        _balances[from] -= 1;
        _balances[to] += 1;
        emit Transfer(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        safeTransferFrom(from, to, tokenId, "");
    }

    function safeTransferFrom(address from, address to, uint256 tokenId, bytes memory data) public {
        transferFrom(from, to, tokenId);
        if (to.code.length > 0) {
            require(IERC721Receiver(to).onERC721Received(msg.sender, from, tokenId, data) == IERC721Receiver.onERC721Received.selector, "unsafe receiver");
        }
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x80ac58cd;
    }
}
