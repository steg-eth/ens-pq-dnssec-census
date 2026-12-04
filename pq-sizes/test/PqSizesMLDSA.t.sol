// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Optional part: real ML-DSA-44 verification through the e2287fc oracle, using Fireblocks' evm-ml-dsa-verifier
// (github.com/fireblocks-labs/evm-ml-dsa-verifier @ cca262b, MIT). UNAUDITED RESEARCH CODE, used here only to measure gas.
// Its verify(address pkBlob, bytes msg, bytes sig) reads a pre-expanded key (20,545 bytes) from a data contract, so a
// test-only adapter maps keccak256(public key) to that contract. Run: FOUNDRY_PROFILE=fb forge test --mc PqSizesMLDSA -vv
import {Test, console2} from "forge-std/Test.sol";
import {DNSSECImpl} from "../src/ens/contracts/dnssec-oracle/DNSSECImpl.sol";
import {DNSSEC} from "../src/ens/contracts/dnssec-oracle/DNSSEC.sol";
import {Algorithm} from "../src/ens/contracts/dnssec-oracle/algorithms/Algorithm.sol";
import {SHA256Digest} from "../src/ens/contracts/dnssec-oracle/digests/SHA256Digest.sol";

interface IMLDSA44Verifier {
    function verify(address pkBlob, bytes calldata message, bytes calldata signature) external view returns (bool);
}

/// Test-only glue between the oracle's Algorithm interface (DNSKEY RDATA in) and the Fireblocks verifier (key blob in).
contract MLDSA44Adapter is Algorithm {
    IMLDSA44Verifier public immutable v;
    mapping(bytes32 => address) public blobOf;
    constructor(IMLDSA44Verifier _v) { v = _v; }
    function setBlob(bytes calldata pub, address blob) external { blobOf[keccak256(pub)] = blob; }
    function verify(bytes calldata key, bytes calldata data, bytes calldata sig) external view override returns (bool) {
        if (key.length != 4 + 1312 || sig.length != 2420) return false;
        address blob = blobOf[keccak256(key[4:])];
        if (blob == address(0)) return false;
        return v.verify(blob, data, sig);
    }
}

contract PqSizesMLDSATest is Test {
    MLDSA44Adapter adapter;
    IMLDSA44Verifier verifier;

    function setUp() public {
        string memory root = string.concat(vm.projectRoot(), "/vectors/");
        address helper = address(0xF1600);
        vm.etch(helper, vm.parseBytes(string.concat("0x", vm.readFile(string.concat(root, "fb/f1600_170.hex")))));
        bytes memory init = abi.encodePacked(vm.parseJsonBytes(vm.readFile(string.concat(root, "fb/verifier-initcode.json")), ".bytecode"), abi.encode(helper));
        address va;
        assembly { va := create(0, add(init, 32), mload(init)) }
        require(va != address(0), "verifier deploy failed");
        verifier = IMLDSA44Verifier(va);
        adapter = new MLDSA44Adapter(verifier);
        string memory blobs = vm.readFile(string.concat(root, "fb/blobs.json"));
        string[] memory names = vm.parseJsonKeys(blobs, "$");
        for (uint256 i; i < names.length; i++) {
            string memory k = string.concat(".", names[i]);
            address b = address(uint160(uint256(keccak256(bytes(names[i])))));
            vm.etch(b, vm.parseJsonBytes(blobs, string.concat(k, ".blob")));
            adapter.setBlob(vm.parseJsonBytes(blobs, string.concat(k, ".pub")), b);
        }
    }

    function load(string memory file) internal view returns (bytes memory anchors, uint256 t, DNSSEC.RRSetWithSignature[] memory input) {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/vectors/", file));
        anchors = vm.parseJsonBytes(j, ".anchors");
        t = vm.parseJsonUint(j, ".now");
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".input[", vm.toString(n), "]"))) n++;
        input = new DNSSEC.RRSetWithSignature[](n);
        for (uint256 i; i < n; i++) {
            string memory k = string.concat(".input[", vm.toString(i), "]");
            input[i] = DNSSEC.RRSetWithSignature(vm.parseJsonBytes(j, string.concat(k, ".rrset")), vm.parseJsonBytes(j, string.concat(k, ".sig")));
        }
    }

    function run(string memory label, string memory file) internal returns (uint256 g) {
        (bytes memory anchors, uint256 t, DNSSEC.RRSetWithSignature[] memory input) = load(file);
        DNSSECImpl o = new DNSSECImpl(anchors);
        o.setDigest(2, new SHA256Digest());
        o.setAlgorithm(18, adapter);
        bytes memory cd = abi.encodeWithSignature("verifyRRSet((bytes,bytes)[],uint256)", input, t);
        o.anchors();
        g = gasleft();
        (bool ok,) = address(o).staticcall(cd);
        g -= gasleft();
        assertTrue(ok, "real ML-DSA-44 verification of the whole proof failed");
        console2.log(string.concat(label, ": RRsets=", vm.toString(input.length), " calldata=", vm.toString(cd.length), " execGas(real verify)=", vm.toString(g)));
        // A flipped signature byte must be rejected.
        input[input.length - 1].sig[100] ^= 0x01;
        (ok,) = address(o).staticcall(abi.encodeWithSignature("verifyRRSet((bytes,bytes)[],uint256)", input, t));
        assertFalse(ok, "tampered signature accepted");
    }

    function test_oneVerify_draftMX() public view {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/vectors/vectors.json"));
        string memory blobs = vm.readFile(string.concat(vm.projectRoot(), "/vectors/fb/blobs.json"));
        address b = adapter.blobOf(keccak256(vm.parseJsonBytes(blobs, ".draft.pub")));
        bytes memory data = vm.parseJsonBytes(j, ".mx_data");
        bytes memory sig = vm.parseJsonBytes(j, ".mx_sig");
        uint256 g = gasleft();
        bool ok = verifier.verify(b, data, sig);
        g -= gasleft();
        assertTrue(ok);
        console2.log(string.concat("one verify() of the draft MX RRSIG, direct: gas=", vm.toString(g)));
    }

    function test_draft_real() public { run("draft (DNSKEY + MX)", "draft-input.json"); }
    function test_chain_csk_real() public { run("chain-csk", "chain-csk.json"); }
    function test_chain_kskzsk_real() public { run("chain-ksk-zsk", "chain-ksk-zsk.json"); }
}
