// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Local test only (no mainnet transactions): does the pending DNSSEC oracle (ens-contracts e2287fc, DNSSECImpl) parse
// ML-DSA-44 keys (1,312 bytes) and signatures (2,420 bytes), and what do calldata and gas look like?
// Algorithm 18 is a stub: it does not verify anything. DS digest type 2 uses the real SHA256Digest from e2287fc.
import {Test, console2} from "forge-std/Test.sol";
import {DNSSECImpl} from "../src/ens/contracts/dnssec-oracle/DNSSECImpl.sol";
import {DNSSEC} from "../src/ens/contracts/dnssec-oracle/DNSSEC.sol";
import {Algorithm} from "../src/ens/contracts/dnssec-oracle/algorithms/Algorithm.sol";
import {SHA256Digest} from "../src/ens/contracts/dnssec-oracle/digests/SHA256Digest.sol";

/// Returns true for any input.
contract StubTrue is Algorithm {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure override returns (bool) { return true; }
}

/// verify() is called with STATICCALL, so a stub cannot store what it received. This one reverts with the lengths;
/// the revert propagates out of the oracle, where the test decodes it.
contract StubLengths is Algorithm {
    error Received(uint256 keyLen, uint256 dataLen, uint256 sigLen, uint8 keyAlgorithm);
    function verify(bytes calldata key, bytes calldata data, bytes calldata sig) external pure override returns (bool) {
        revert Received(key.length, data.length, sig.length, uint8(key[3]));
    }
}

contract PqSizesTest is Test {
    struct Case { bytes anchors; uint256 now_; DNSSEC.RRSetWithSignature[] input; }

    function load(string memory file) internal view returns (Case memory c) {
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/vectors/", file));
        c.anchors = vm.parseJsonBytes(j, ".anchors");
        c.now_ = vm.parseJsonUint(j, ".now");
        uint256 n;
        while (vm.keyExistsJson(j, string.concat(".input[", vm.toString(n), "]"))) n++;
        c.input = new DNSSEC.RRSetWithSignature[](n);
        for (uint256 i; i < n; i++) {
            string memory k = string.concat(".input[", vm.toString(i), "]");
            c.input[i] = DNSSEC.RRSetWithSignature(vm.parseJsonBytes(j, string.concat(k, ".rrset")), vm.parseJsonBytes(j, string.concat(k, ".sig")));
        }
    }

    function oracle(bytes memory anchors, Algorithm alg) internal returns (DNSSECImpl o) {
        o = new DNSSECImpl(anchors);
        o.setDigest(2, new SHA256Digest());
        o.setAlgorithm(18, alg);
    }

    function prefix(DNSSEC.RRSetWithSignature[] memory a, uint256 n) internal pure returns (DNSSEC.RRSetWithSignature[] memory b) {
        b = new DNSSEC.RRSetWithSignature[](n);
        for (uint256 i; i < n; i++) b[i] = a[i];
    }

    /// Calldata of verifyRRSet(input, now), as a transaction (or eth_call) to the oracle would send it.
    function calldataStats(DNSSEC.RRSetWithSignature[] memory input, uint256 t) internal pure returns (uint256 len, uint256 zeros, uint256 std, uint256 floor) {
        bytes memory cd = abi.encodeWithSignature("verifyRRSet((bytes,bytes)[],uint256)", input, t);
        len = cd.length;
        for (uint256 i; i < cd.length; i++) if (cd[i] == 0) zeros++;
        std = zeros * 4 + (len - zeros) * 16;              // EIP-2028 calldata gas
        floor = 10 * (zeros + 4 * (len - zeros));          // EIP-7623 floor (Prague): 10 gas per token, on top of 21,000
    }

    struct Row { uint256 n; uint256 rrset; uint256 sig; uint256 len; uint256 zeros; uint256 std; uint256 floor; uint256 exec; uint256 execThis; }

    function logRow(string memory label, Row memory r) internal pure {
        console2.log(string.concat(label, " n=", vm.toString(r.n), " rrset=", vm.toString(r.rrset), " sig=", vm.toString(r.sig),
            " calldata=", vm.toString(r.len), " zeros=", vm.toString(r.zeros)));
        console2.log(string.concat("    calldataGas=", vm.toString(r.std), " floorGas=", vm.toString(r.floor),
            " execGas=", vm.toString(r.exec), " execGasThisRRset=", vm.toString(r.execThis)));
    }

    function measure(string memory label, Case memory c) internal {
        DNSSECImpl o = oracle(c.anchors, new StubTrue());
        uint256 prev;
        for (uint256 n = 1; n <= c.input.length; n++) {
            Row memory r;
            DNSSEC.RRSetWithSignature[] memory p = prefix(c.input, n);
            bytes memory cd = abi.encodeWithSignature("verifyRRSet((bytes,bytes)[],uint256)", p, c.now_);
            o.anchors(); // warm the oracle account so the measured call has no cold-access surcharge
            uint256 g = gasleft();
            (bool ok,) = address(o).staticcall(cd);   // the oracle call alone: excludes 21,000 base, calldata gas, encoding
            r.exec = g - gasleft();
            require(ok, "verifyRRSet reverted");
            (r.len, r.zeros, r.std, r.floor) = calldataStats(p, c.now_);
            r.n = n; r.rrset = c.input[n - 1].rrset.length; r.sig = c.input[n - 1].sig.length; r.execThis = r.exec - prev;
            prev = r.exec;
            logRow(label, r);
        }
    }

    /// Draft vectors: anchors = the draft's DS for example.com; DNSKEY RRset (self-signed, RRSIG generated from the
    /// draft's seed) then the draft's MX RRset with the draft's RRSIG. Stub returns true.
    function test_draftVectors_parseAndVerify() public {
        Case memory c = load("draft-input.json");
        DNSSECImpl o = oracle(c.anchors, new StubTrue());
        (bytes memory rrs,) = o.verifyRRSet(c.input, c.now_);
        assertGt(rrs.length, 0);
        measure("draft", c);
    }

    /// The stub receives the full DNSKEY RDATA (4 + 1,312 bytes), the signed data, and the 2,420-byte signature.
    function test_draftVectors_stubReceivesFullSizes() public {
        Case memory c = load("draft-input.json");
        DNSSECImpl o = oracle(c.anchors, new StubLengths());
        vm.expectRevert(abi.encodeWithSelector(StubLengths.Received.selector, 1316, c.input[0].rrset.length, 2420, 18));
        o.verifyRRSet(c.input, c.now_);
        // Second RRset: anchor the DNSKEY directly so the first call to the stub is the MX check.
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/vectors/vectors.json"));
        bytes memory keyrr = abi.encodePacked(hex"076578616d706c6503636f6d00", uint16(48), uint16(1), uint32(3600), uint16(1316), vm.parseJsonBytes(j, ".dnskey_rdata"));
        DNSSECImpl o2 = oracle(keyrr, new StubLengths());
        vm.expectRevert(abi.encodeWithSelector(StubLengths.Received.selector, 1316, c.input[1].rrset.length, 2420, 18));
        o2.verifyRRSet(prefix2(c.input[1]), c.now_);
    }

    function prefix2(DNSSEC.RRSetWithSignature memory x) internal pure returns (DNSSEC.RRSetWithSignature[] memory b) {
        b = new DNSSEC.RRSetWithSignature[](1); b[0] = x;
    }

    /// Exact bytes: the oracle passes the key RDATA and signature through unchanged.
    function test_draftVectors_exactCalldataToVerifier() public {
        Case memory c = load("draft-input.json");
        StubTrue s = new StubTrue();
        DNSSECImpl o = oracle(c.anchors, s);
        string memory j = vm.readFile(string.concat(vm.projectRoot(), "/vectors/vectors.json"));
        bytes memory keyrd = vm.parseJsonBytes(j, ".dnskey_rdata");
        vm.expectCall(address(s), abi.encodeCall(Algorithm.verify, (keyrd, c.input[0].rrset, c.input[0].sig)));
        vm.expectCall(address(s), abi.encodeCall(Algorithm.verify, (keyrd, c.input[1].rrset, c.input[1].sig)));
        o.verifyRRSet(c.input, c.now_);
    }

    /// A wrong DS digest is still rejected (the DS step is real, not stubbed).
    function test_draftVectors_wrongDSRejected() public {
        Case memory c = load("draft-input.json");
        bytes memory a = c.anchors; a[a.length - 1] = bytes1(uint8(a[a.length - 1]) ^ 1);
        DNSSECImpl o = oracle(a, new StubTrue());
        vm.expectRevert(abi.encodeWithSelector(DNSSECImpl.NoMatchingProof.selector, hex"076578616d706c6503636f6d00"));
        o.verifyRRSet(c.input, c.now_);
    }

    function test_chain_csk() public { measure("chain-csk", load("chain-csk.json")); }
    function test_chain_kskzsk() public { measure("chain-ksk-zsk", load("chain-ksk-zsk.json")); }
}
