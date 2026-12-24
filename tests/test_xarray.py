# This file is Copyright 2026 the zram-vol3 authors and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""The XArray walker on hand-built trees: value entries, folios, sibling slots (multi-index
entries of any order), retry / zero entries, multi-level trees, a single entry at the head, and
corrupt trees (a node below shift 0, a child at the wrong shift, an unreadable node), whose lost
parts the walk names by first index and order."""

import pytest
from volatility3.framework import exceptions
from volatility3.plugins.zram_support import xarray

NODE = 0xFFFF888000100000
FOLIO = 0xFFFFEA0000004000


def sibling(slot):
    return (slot << 2) | 2


def tree(nodes):
    """read_node over {address: (shift, {slot: entry})}."""

    def read(address):
        if address not in nodes:
            raise exceptions.InvalidAddressException("test", address, "no node")
        shift, slots = nodes[address]
        return shift, tuple(slots.get(i, 0) for i in range(64))

    return read


def walk(head, nodes):
    """([(index, order, value) of every entry], [(index, order) of every lost part])."""
    found = list(xarray.walk(head, tree(nodes), 64))
    assert [part.index for part in found] == sorted(part.index for part in found)
    return (
        [(e.index, e.order, e.value) for e in found if isinstance(e, xarray.Entry)],
        [(e.index, e.order) for e in found if isinstance(e, xarray.Lost)],
    )


def test_empty_and_single_head_entries():
    assert walk(0, {}) == ([], [])
    assert walk(FOLIO, {}) == ([(0, 0, FOLIO)], [])
    value = xarray.make_swap_entry(0, 77)
    assert walk(value, {}) == ([(0, 0, value)], [])
    assert walk(xarray.ZERO_ENTRY, {}) == ([], [])
    # A retry entry never stands at the head, and an unreadable root loses the whole tree.
    assert walk(xarray.RETRY_ENTRY, {}) == ([], [(0, None)])
    assert walk(NODE + 2, {}) == ([], [(0, None)])


def test_values_folios_and_internal_entries_in_one_node():
    v1 = xarray.make_swap_entry(0, 10)
    v2 = xarray.make_swap_entry(2, 1 << 40)
    nodes = {
        NODE: (
            0,
            {
                0: FOLIO,
                1: v1,
                3: xarray.RETRY_ENTRY,
                4: xarray.ZERO_ENTRY,
                5: v2,
                7: sibling(2),
            },
        )
    }
    found, lost = walk(NODE + 2, nodes)
    # The zero entry reads as empty. The retry entry and the stray sibling at slot 7 (its target,
    # slot 2, is empty) are in no valid tree: their indices are unknown.
    assert found == [(0, 0, FOLIO), (1, 0, v1), (5, 0, v2)]
    assert lost == [(3, 0), (7, 0)]
    assert xarray.swap_entry(v2) == (2, 1 << 40)


@pytest.mark.parametrize("order", [1, 2, 4])
def test_small_multi_index_entries_use_siblings_in_a_leaf(order):
    value = xarray.make_swap_entry(0, 100)
    slots = {8: value}
    for j in range(1, 1 << order):
        slots[8 + j] = sibling(8)
    slots[8 + (1 << order)] = FOLIO
    found, _ = walk(NODE + 2, {NODE: (0, slots)})
    assert found == [(8, order, value), (8 + (1 << order), 0, FOLIO)]


@pytest.mark.parametrize("shift", [0, 6])
@pytest.mark.parametrize("run, covered", [(3, 2), (5, 4), (6, 4), (7, 4)])
def test_the_rest_of_a_half_written_run_is_lost(run, covered, shift):
    """xas_store writes an entry and then its siblings one by one: a run of slots that is no power
    of two was caught half way. A sibling never reads as empty (xas_descend)."""
    value = xarray.make_swap_entry(0, 100)
    slots = {8: value, **{8 + j: sibling(8) for j in range(1, run)}}
    found, lost = walk(NODE + 2, {NODE: (shift, slots)})
    assert found == [(8 << shift, shift + covered.bit_length() - 1, value)]
    assert lost == [((8 + j) << shift, shift) for j in range(covered, run)]


def test_order9_entry_in_a_shift6_node_and_a_deeper_leaf():
    """7.0: a 2 MiB shmem folio swapped whole is one value entry of order 9 (8 slots of 64)."""
    leaf = NODE + 0x1000
    big = xarray.make_swap_entry(0, 4096)
    slots = {0: leaf + 2, 8: big}
    for j in range(1, 8):
        slots[8 + j] = sibling(8)
    slots[17] = FOLIO  # an order-6 folio entry (whole slot at shift 6, no siblings)
    nodes = {NODE: (6, slots), leaf: (0, {3: xarray.make_swap_entry(0, 5)})}
    found, lost = walk(NODE + 2, nodes)
    assert found == [
        (3, 0, xarray.make_swap_entry(0, 5)),
        (512, 9, big),
        (17 * 64, 6, FOLIO),
    ]
    assert lost == []
    entry = xarray.Entry(512, 9, big)
    assert entry.is_value and entry.pages == 512


def test_three_levels():
    mid = NODE + 0x1000
    leaf = NODE + 0x2000
    value = xarray.make_swap_entry(1, 9)
    nodes = {NODE: (12, {2: mid + 2}), mid: (6, {5: leaf + 2}), leaf: (0, {7: value})}
    found, _ = walk(NODE + 2, nodes)
    assert found == [((2 << 12) + (5 << 6) + 7, 0, value)]


def test_corrupt_trees_lose_only_the_bad_part():
    good = xarray.make_swap_entry(0, 1)
    bad_leaf = NODE + 0x1000
    wrong_shift = NODE + 0x2000
    nodes = {
        NODE: (6, {0: bad_leaf + 2, 1: wrong_shift + 2, 2: NODE + 0x3000 + 2, 3: good}),
        # A node pointer inside a shift-0 node is not followed.
        bad_leaf: (0, {0: NODE + 0x4000 + 2, 1: good}),
        # A child must be at shift 0 under shift 6.
        wrong_shift: (6, {0: good}),
        # NODE + 0x3000 is unreadable.
    }
    found, lost = walk(NODE + 2, nodes)
    assert found == [(1, 0, good), (3 << 6, 6, good)]
    # One index of the bad leaf, and all 64 under each of the other two nodes.
    assert lost == [(0, 0), (1 << 6, 6), (2 << 6, 6)]


def test_swap_entry_round_trip():
    for swap_type, offset in [(0, 0), (0, 1), (3, 262143), (31, (1 << 58) - 1)]:
        entry = xarray.make_swap_entry(swap_type, offset)
        assert xarray.is_value(entry) and not xarray.is_internal(entry)
        assert xarray.swap_entry(entry) == (swap_type, offset)


def load(head, index, nodes):
    """xarray.load over {address: (shift, {slot: entry})}; slots past the node may hold decoys."""

    def read_shift(node):
        return nodes[node][0]

    def read_slot(node, slot):
        return nodes[node][1].get(slot, 0)

    return xarray.load(head, index, read_shift, read_slot, 64)


def test_load_resolves_siblings_and_descends():
    leaf = NODE + 0x1000
    value = xarray.make_swap_entry(0, 9)
    nodes = {
        NODE: (6, {1: leaf + 2}),
        leaf: (0, {4: FOLIO, 5: sibling(4), 6: sibling(4), 9: value}),
    }
    assert load(NODE + 2, 64 + 4, nodes) == FOLIO
    assert load(NODE + 2, 64 + 6, nodes) == FOLIO  # sibling slot -> the slot it names
    assert load(NODE + 2, 64 + 9, nodes) == value
    assert load(NODE + 2, 64 + 10, nodes) == 0
    assert load(NODE + 2, 3, nodes) == 0  # empty top slot
    assert load(NODE + 2, 64 * 64, nodes) == 0  # beyond the tree
    assert load(FOLIO, 0, {}) == FOLIO and load(FOLIO, 1, {}) == 0
    assert load(xarray.RETRY_ENTRY, 0, {}) == 0


def test_load_retry_and_zero_entries_are_empty_not_siblings():
    """Retry (256 << 2 | 2) and zero (257 << 2 | 2) entries are internal but not siblings: read as
    siblings they would name slot 256 / 257 of a 64-slot node, past its end (the decoys)."""
    nodes = {
        NODE: (
            0,
            {3: xarray.RETRY_ENTRY, 4: xarray.ZERO_ENTRY, 256: FOLIO, 257: FOLIO + 64},
        )
    }
    assert load(NODE + 2, 3, nodes) == 0
    assert load(NODE + 2, 4, nodes) == 0
    assert not xarray.is_sibling(xarray.RETRY_ENTRY) and not xarray.is_sibling(
        xarray.ZERO_ENTRY
    )
    assert xarray.is_sibling(sibling(0)) and xarray.is_sibling(sibling(62))


def test_load_refuses_corrupt_trees():
    child = NODE + 0x1000
    # A node pointer in a shift-0 node, and a child not exactly one level down.
    assert load(NODE + 2, 0, {NODE: (0, {0: child + 2}), child: (0, {0: FOLIO})}) == 0
    assert load(NODE + 2, 0, {NODE: (6, {0: child + 2}), child: (6, {0: FOLIO})}) == 0
