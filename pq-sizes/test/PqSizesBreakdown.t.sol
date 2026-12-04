// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// Gas breakdown of the 6-RRset ML-DSA-44 chains (added 2026-12-04). Same profile and fixtures as PqSizesMLDSA.t.sol:
//   FOUNDRY_PROFILE=fb forge test --mc PqSizesBreakdown -vv
// For each RRset i it logs: (a) the oracle's cumulative execution gas for the first i RRsets with the real verifier and
// (b) with a stub that returns true, both in this build; (c) one direct verifier.verify() on that RRset's signed data
// and signature, with the matching key blob. (a) - (b) per step is the verification cost inside the oracle.
import {Test, console2} from "forge-std/Test.sol";
import {DNSSECImpl} from "../src/ens/contracts/dnssec-oracle/DNSSECImpl.sol";
import {DNSSEC} from "../src/ens/contracts/dnssec-oracle/DNSSEC.sol";
import {Algorithm} from "../src/ens/contracts/dnssec-oracle/algorithms/Algorithm.sol";
import {SHA256Digest} from "../src/ens/contracts/dnssec-oracle/digests/SHA256Digest.sol";
import {PqSizesMLDSATest, MLDSA44Adapter, IMLDSA44Verifier} from "./PqSizesMLDSA.t.sol";

contract StubTrueB is Algorithm {
    function verify(bytes calldata, bytes calldata, bytes calldata) external pure override returns (bool) { return true; }
}

contract PqSizesBreakdownTest is PqSizesMLDSATest {
    function oracleGas(bytes memory anchors, uint256 t, DNSSEC.RRSetWithSignature[] memory input, uint256 n, Algorithm alg)
        internal returns (uint256 g)
    {
        DNSSEC.RRSetWithSignature[] memory p = new DNSSEC.RRSetWithSignature[](n);
        for (uint256 i; i < n; i++) p[i] = input[i];
        DNSSECImpl o = new DNSSECImpl(anchors);
        o.setDigest(2, new SHA256Digest());
        o.setAlgorithm(18, alg);
        bytes memory cd = abi.encodeWithSignature("verifyRRSet((bytes,bytes)[],uint256)", p, t);
        o.anchors();
        g = gasleft();
        (bool ok,) = address(o).staticcall(cd);
        g -= gasleft();
        require(ok, "oracle rejected prefix");
    }

    function directGas(bytes memory data, bytes memory sig) internal view returns (uint256 best) {
        string memory blobs = vm.readFile(string.concat(vm.projectRoot(), "/vectors/fb/blobs.json"));
        string[] memory names = vm.parseJsonKeys(blobs, "$");
        for (uint256 k; k < names.length; k++) {
            address b = address(uint160(uint256(keccak256(bytes(names[k])))));
            uint256 g = gasleft();
            bool ok = verifier.verify(b, data, sig);
            g -= gasleft();
            if (ok) return g;
        }
        revert("no key verifies this RRset");
    }

    function breakdown(string memory label, string memory file) internal {
        (bytes memory anchors, uint256 t, DNSSEC.RRSetWithSignature[] memory input) = load(file);
        StubTrueB stub = new StubTrueB();
        uint256 prevR; uint256 prevS;
        for (uint256 n = 1; n <= input.length; n++) {
            uint256 r = oracleGas(anchors, t, input, n, adapter);
            uint256 s = oracleGas(anchors, t, input, n, stub);
            uint256 d = directGas(input[n - 1].rrset, input[n - 1].sig);
            console2.log(string.concat(label, " n=", vm.toString(n), " signedData=", vm.toString(input[n - 1].rrset.length),
                " realCum=", vm.toString(r), " stubCum=", vm.toString(s), " verifyInOracle=", vm.toString((r - prevR) - (s - prevS)),
                " oracleOwn=", vm.toString(s - prevS), " directVerify=", vm.toString(d)));
            prevR = r; prevS = s;
        }
    }

    function test_breakdown_kskzsk() public { breakdown("ksk-zsk", "chain-ksk-zsk.json"); }
    function test_breakdown_csk() public { breakdown("csk", "chain-csk.json"); }
}
