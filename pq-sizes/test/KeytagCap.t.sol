// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

// The only size check on the ML-DSA-44 path: RRUtils.computeKeytag rejects DNSKEY RDATA over 8,192 bytes
// ("Long keys not permitted"). ML-DSA-44 RDATA is 1,316 bytes.
import {Test} from "forge-std/Test.sol";
import {RRUtils} from "../src/ens/contracts/dnssec-oracle/RRUtils.sol";

contract KeytagHarness {
    function keytag(bytes memory data) external pure returns (uint16) { return RRUtils.computeKeytag(data); }
}

contract KeytagCapTest is Test {
    KeytagHarness h = new KeytagHarness();

    function test_mldsa44RdataAccepted() public view { h.keytag(new bytes(1316)); }
    function test_8192Accepted() public view { h.keytag(new bytes(8192)); }
    function test_8193Rejected() public {
        vm.expectRevert(bytes("Long keys not permitted"));
        h.keytag(new bytes(8193));
    }
}
