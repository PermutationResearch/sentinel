// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IWithdrawalRight {
    function ownerOf(uint256 tokenId) external view returns (address);
    function transferFrom(address from, address to, uint256 tokenId) external;
}

interface IERC721ReceiverEscrow {
    function onERC721Received(address, address, uint256, bytes calldata) external returns (bytes4);
}

/// @notice Audit candidate. Escrows one withdrawal-right token per loan and
/// requires separate servicer and trustee default authorizations.
contract LoanEntitlementEscrow is IERC721ReceiverEscrow {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant SERVICER_ROLE = keccak256("SERVICER_ROLE");
    bytes32 public constant TRUSTEE_ROLE = keccak256("TRUSTEE_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    struct Pledge {
        address token;
        uint256 tokenId;
        address borrower;
        address defaultRecipient;
        bool active;
        bytes32 servicerDefaultHash;
        bytes32 trusteeDefaultHash;
    }

    mapping(bytes32 => mapping(address => bool)) public hasRole;
    mapping(bytes32 => Pledge) public pledges;
    mapping(bytes32 => bool) public consumedInstructions;
    mapping(bytes32 => bytes32) public servicerPledgeAuthorization;
    mapping(bytes32 => bytes32) public trusteePledgeAuthorization;
    mapping(bytes32 => bytes32) public trusteeReleaseAuthorization;
    mapping(bytes32 => address) public servicerPledgeAuthorizer;
    mapping(bytes32 => address) public trusteePledgeAuthorizer;
    mapping(bytes32 => address) public trusteeReleaseAuthorizer;
    mapping(bytes32 => address) public servicerDefaultAuthorizer;
    mapping(bytes32 => address) public trusteeDefaultAuthorizer;
    mapping(bytes32 => bool) public consumedLoanIds;
    address public immutable entitlementToken;
    bool public paused;

    event Pledged(bytes32 indexed loanId, address indexed token, uint256 indexed tokenId, address borrower);
    event Released(bytes32 indexed loanId, address indexed borrower, bytes32 settlementRefHash);
    event DefaultAuthorized(bytes32 indexed loanId, bytes32 instructionHash, bytes32 role);
    event DefaultExecuted(bytes32 indexed loanId, address indexed recipient, bytes32 instructionHash);
    event PledgeAuthorized(bytes32 indexed loanId, bytes32 authorizationHash, bytes32 role);
    event ReleaseAuthorized(bytes32 indexed loanId, bytes32 settlementRefHash, bytes32 role);
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);
    event PausedSet(bool paused, address indexed sender);

    modifier onlyRole(bytes32 role) { require(hasRole[role][msg.sender], "missing role"); _; }

    constructor(address admin, address approvedEntitlementToken) {
        require(admin != address(0) && approvedEntitlementToken != address(0), "zero address");
        hasRole[ADMIN_ROLE][admin] = true;
        entitlementToken = approvedEntitlementToken;
    }

    function grantRole(bytes32 role, address account) external onlyRole(ADMIN_ROLE) { require(account != address(0), "zero account"); hasRole[role][account] = true; emit RoleGranted(role, account, msg.sender); }
    function revokeRole(bytes32 role, address account) external onlyRole(ADMIN_ROLE) { hasRole[role][account] = false; emit RoleRevoked(role, account, msg.sender); }
    function setPaused(bool value) external onlyRole(PAUSER_ROLE) { paused = value; emit PausedSet(value, msg.sender); }

    function pledgeAuthorizationHash(
        bytes32 loanId,
        address borrower,
        address defaultRecipient,
        uint256 tokenId,
        bytes32 termsHash
    ) public view returns (bytes32) {
        return keccak256(abi.encode(address(this), block.chainid, loanId, borrower, defaultRecipient, entitlementToken, tokenId, termsHash));
    }

    function authorizePledgeByServicer(
        bytes32 loanId,
        address borrower,
        address defaultRecipient,
        uint256 tokenId,
        bytes32 termsHash
    ) external onlyRole(SERVICER_ROLE) {
        bytes32 authorizationHash = pledgeAuthorizationHash(loanId, borrower, defaultRecipient, tokenId, termsHash);
        require(!consumedLoanIds[loanId] && termsHash != bytes32(0), "invalid pledge authorization");
        servicerPledgeAuthorization[loanId] = authorizationHash;
        servicerPledgeAuthorizer[loanId] = msg.sender;
        emit PledgeAuthorized(loanId, authorizationHash, SERVICER_ROLE);
    }

    function authorizePledgeByTrustee(
        bytes32 loanId,
        address borrower,
        address defaultRecipient,
        uint256 tokenId,
        bytes32 termsHash
    ) external onlyRole(TRUSTEE_ROLE) {
        bytes32 authorizationHash = pledgeAuthorizationHash(loanId, borrower, defaultRecipient, tokenId, termsHash);
        require(!consumedLoanIds[loanId] && termsHash != bytes32(0), "invalid pledge authorization");
        trusteePledgeAuthorization[loanId] = authorizationHash;
        trusteePledgeAuthorizer[loanId] = msg.sender;
        emit PledgeAuthorized(loanId, authorizationHash, TRUSTEE_ROLE);
    }

    function pledge(bytes32 loanId, uint256 tokenId, address defaultRecipient, bytes32 termsHash) external {
        require(!paused && loanId != bytes32(0), "pledging disabled");
        require(!consumedLoanIds[loanId] && !pledges[loanId].active, "loan already pledged");
        require(defaultRecipient != address(0) && defaultRecipient != msg.sender, "invalid default recipient");
        bytes32 authorizationHash = pledgeAuthorizationHash(loanId, msg.sender, defaultRecipient, tokenId, termsHash);
        require(servicerPledgeAuthorization[loanId] == authorizationHash, "servicer pledge authorization missing");
        require(trusteePledgeAuthorization[loanId] == authorizationHash, "trustee pledge authorization missing");
        require(servicerPledgeAuthorizer[loanId] != trusteePledgeAuthorizer[loanId], "servicer/trustee segregation required");
        require(IWithdrawalRight(entitlementToken).ownerOf(tokenId) == msg.sender, "not entitlement holder");
        consumedLoanIds[loanId] = true;
        delete servicerPledgeAuthorization[loanId];
        delete trusteePledgeAuthorization[loanId];
        delete servicerPledgeAuthorizer[loanId];
        delete trusteePledgeAuthorizer[loanId];
        pledges[loanId] = Pledge(entitlementToken, tokenId, msg.sender, defaultRecipient, true, bytes32(0), bytes32(0));
        IWithdrawalRight(entitlementToken).transferFrom(msg.sender, address(this), tokenId);
        emit Pledged(loanId, entitlementToken, tokenId, msg.sender);
    }

    function authorizeReleaseByTrustee(bytes32 loanId, bytes32 settlementRefHash) external onlyRole(TRUSTEE_ROLE) {
        require(pledges[loanId].active && settlementRefHash != bytes32(0), "invalid release authorization");
        trusteeReleaseAuthorization[loanId] = settlementRefHash;
        trusteeReleaseAuthorizer[loanId] = msg.sender;
        emit ReleaseAuthorized(loanId, settlementRefHash, TRUSTEE_ROLE);
    }

    function releaseAfterRepayment(bytes32 loanId, bytes32 settlementRefHash) external onlyRole(SERVICER_ROLE) {
        require(!paused && settlementRefHash != bytes32(0), "invalid release");
        Pledge storage item = pledges[loanId];
        require(item.active, "inactive pledge");
        require(trusteeReleaseAuthorization[loanId] == settlementRefHash, "trustee release authorization missing");
        require(trusteeReleaseAuthorizer[loanId] != msg.sender, "servicer/trustee segregation required");
        delete trusteeReleaseAuthorization[loanId];
        delete trusteeReleaseAuthorizer[loanId];
        item.active = false;
        IWithdrawalRight(item.token).transferFrom(address(this), item.borrower, item.tokenId);
        emit Released(loanId, item.borrower, settlementRefHash);
    }

    function defaultInstructionHash(bytes32 loanId, bytes32 defaultEvidenceHash) public view returns (bytes32) {
        Pledge storage item = pledges[loanId];
        require(item.active && defaultEvidenceHash != bytes32(0), "invalid default evidence");
        return keccak256(abi.encode(address(this), block.chainid, loanId, item.token, item.tokenId, item.defaultRecipient, defaultEvidenceHash));
    }

    function authorizeDefaultByServicer(bytes32 loanId, bytes32 defaultEvidenceHash) external onlyRole(SERVICER_ROLE) {
        bytes32 instructionHash = defaultInstructionHash(loanId, defaultEvidenceHash);
        require(!consumedInstructions[instructionHash], "instruction consumed");
        pledges[loanId].servicerDefaultHash = instructionHash;
        servicerDefaultAuthorizer[loanId] = msg.sender;
        emit DefaultAuthorized(loanId, instructionHash, SERVICER_ROLE);
    }

    function authorizeDefaultByTrustee(bytes32 loanId, bytes32 defaultEvidenceHash) external onlyRole(TRUSTEE_ROLE) {
        bytes32 instructionHash = defaultInstructionHash(loanId, defaultEvidenceHash);
        require(!consumedInstructions[instructionHash], "instruction consumed");
        pledges[loanId].trusteeDefaultHash = instructionHash;
        trusteeDefaultAuthorizer[loanId] = msg.sender;
        emit DefaultAuthorized(loanId, instructionHash, TRUSTEE_ROLE);
    }

    function executeDefault(bytes32 loanId) external {
        require(!paused, "execution paused");
        Pledge storage item = pledges[loanId];
        bytes32 instructionHash = item.servicerDefaultHash;
        require(item.active && instructionHash != bytes32(0), "default not authorized");
        require(item.trusteeDefaultHash == instructionHash, "authorization mismatch");
        require(servicerDefaultAuthorizer[loanId] != trusteeDefaultAuthorizer[loanId], "servicer/trustee segregation required");
        require(!consumedInstructions[instructionHash], "instruction consumed");
        consumedInstructions[instructionHash] = true;
        item.active = false;
        IWithdrawalRight(item.token).transferFrom(address(this), item.defaultRecipient, item.tokenId);
        emit DefaultExecuted(loanId, item.defaultRecipient, instructionHash);
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        revert("direct safe transfers disabled");
    }
}
