package firmware.mcs51;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.zip.CRC32;
import org.junit.jupiter.api.Test;

class Mcs51FirmwareTest {
    @Test
    void splitsVerifiedBanks() {
        final int payload = 0x17ed6;
        final byte[] image = new byte[payload + 10];
        final ByteBuffer buffer = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(payload);
        Arrays.fill(image, 4, 4 + 0x8000, (byte) 1);
        Arrays.fill(image, 4 + 0x8000, 4 + 0xff6b, (byte) 2);
        Arrays.fill(image, 4 + 0xff6b, 4 + payload, (byte) 3);
        int sum = 0;
        for (int i = 4; i < 4 + payload; i++) {
            sum += Byte.toUnsignedInt(image[i]);
        }
        final CRC32 crc = new CRC32();
        crc.update(image, 4, payload);
        buffer.position(4 + payload);
        buffer.put((byte) 0xa5).put((byte) sum).putInt((int) crc.getValue());
        final byte[] bank0 = AsmediaImage.bank(image, 0);
        final byte[] bank1 = AsmediaImage.bank(image, 1);
        assertEquals(0xff6b, bank0.length);
        assertArrayEquals(Arrays.copyOf(bank0, 0x8000), Arrays.copyOf(bank1, 0x8000));
        assertEquals(2, bank0[0x8000]);
        assertEquals(3, bank1[0x8000]);
        image[42] ^= 1;
        assertThrows(IllegalArgumentException.class, () -> AsmediaImage.bank(image, 0));
    }

    @Test
    void validatesSwitchTargetsAndTermination() {
        final byte[] image = new byte[256];
        final byte[] table = {0x12, 0, 0x40, 0, 0x60, 1, 0, 0x70, 2, 0, 0, 0, 0x50};
        System.arraycopy(table, 0, image, 0x10, table.length);
        final KeilSwitchTable.Table parsed = KeilSwitchTable.parse(image, 0x10, 0x40).orElseThrow();
        assertEquals(0x1d, parsed.end());
        assertEquals(2, parsed.cases().size());
        assertEquals(0x50, parsed.defaultTarget());
        image[0x18] = 1;
        assertTrue(KeilSwitchTable.parse(image, 0x10, 0x40).isEmpty());
        image[0x18] = 2;
        image[0x14] = 0x14;
        assertTrue(KeilSwitchTable.parse(image, 0x10, 0x40).isEmpty());
        assertTrue(KeilSwitchTable.parse(Arrays.copyOf(image, 0x19), 0x10, 0x40).isEmpty());
    }

    @Test
    void recognizesVectorJumpForms() {
        final byte[] image = new byte[0x900];
        image[0] = 2;
        image[1] = 1;
        image[3] = 0x21;
        image[4] = 0x50;
        image[11] = (byte) 0x80;
        image[12] = (byte) -9;
        assertEquals(0x100, Mcs51Code.jumpTarget(image, 0).orElseThrow());
        assertEquals(0x150, Mcs51Code.jumpTarget(image, 3).orElseThrow());
        assertEquals(4, Mcs51Code.jumpTarget(image, 11).orElseThrow());
        assertTrue(Mcs51Code.jumpTarget(image, 0x8ff).isEmpty());
        image[1] = 0x10;
        assertTrue(Mcs51Code.jumpTarget(image, 0).isEmpty());
    }

    @Test
    void recognizesKeilHelpersWithoutAcceptingUnrelatedCalls() {
        final byte[] image = new byte[0x100];
        final HexFormat hex = HexFormat.of();
        final byte[] copy = hex.parseHex("a8828583f0d083d082120060120060120060120060e473");
        final byte[] copyByte = hex.parseHex("e493a3c583c5f0c583c8c582c8f0a3c583c5f0c583c8c582c822");
        final byte[] store = hex.parseHex("ecf0a3edf0a3eef0a3eff022");
        final byte[] sw = hex.parseHex("d083d082f8e4937012740193700da3a393");
        System.arraycopy(copy, 0, image, 0x10, copy.length);
        System.arraycopy(copyByte, 0, image, 0x60, copyByte.length);
        System.arraycopy(store, 0, image, 0x80, store.length);
        System.arraycopy(sw, 0, image, 0xa0, sw.length);
        assertEquals(List.of(0x10), KeilRuntime.inlineCopies(image));
        assertTrue(KeilRuntime.transfers(image).contains(new KeilRuntime.Transfer(0x80, 4, false, 3, false)));
        assertTrue(KeilRuntime.transfers(image).contains(new KeilRuntime.Transfer(0x83, 3, false, 2, false)));
        assertEquals(List.of(0xa0), KeilSwitchTable.helpers(image));
        image[0x1b] = 0x61;
        assertTrue(KeilRuntime.inlineCopies(image).isEmpty());
    }

    @Test
    void tracesDirectPointerUpdatesAndRejectsUnknownAssignments() {
        final HexFormat hex = HexFormat.of();
        assertEquals(0x1234, Mcs51Code.pointerAfter(0, hex.parseHex("901234")).orElseThrow());
        assertEquals(0x1200, Mcs51Code.pointerAfter(0x12ff, hex.parseHex("0582")).orElseThrow());
        assertEquals(0x12ff, Mcs51Code.pointerAfter(0x1200, hex.parseHex("1582")).orElseThrow());
        assertEquals(0x1300, Mcs51Code.pointerAfter(0x12ff, hex.parseHex("a3")).orElseThrow());
        assertEquals(0x1234, Mcs51Code.pointerAfter(0x1254, hex.parseHex("758234")).orElseThrow());
        assertEquals(0x1212, Mcs51Code.pointerAfter(0x1234, hex.parseHex("858382")).orElseThrow());
        assertEquals(0x12f4, Mcs51Code.pointerAfter(0x1234, hex.parseHex("4382c0")).orElseThrow());
        assertEquals(0x1234, Mcs51Code.pointerAfter(0x1234, hex.parseHex("e582")).orElseThrow());
        assertTrue(Mcs51Code.pointerAfter(0x1234, hex.parseHex("f582")).isEmpty());
        assertTrue(Mcs51Code.pointerAfter(0x1234, hex.parseHex("759301")).isEmpty());
    }

    @Test
    void recognizesVariableWidthRegisterLoadsAndStores() {
        final byte[] image = new byte[128];
        final HexFormat hex = HexFormat.of();
        final byte[] load = hex.parseHex("e0fba3e0faa3e0f922");
        final byte[] store = hex.parseHex("e8f0a3e9f0a322");
        System.arraycopy(load, 0, image, 0x10, load.length);
        System.arraycopy(store, 0, image, 0x30, store.length);
        final List<KeilRuntime.Transfer> transfers = KeilRuntime.transfers(image);
        assertTrue(transfers.contains(new KeilRuntime.Transfer(0x10, 3, true, 2, false)));
        assertTrue(transfers.contains(new KeilRuntime.Transfer(0x13, 2, true, 1, false)));
        assertTrue(transfers.contains(new KeilRuntime.Transfer(0x30, 2, false, 2, false)));
        image[0x16] = (byte) 0x93;
        assertTrue(KeilRuntime.transfers(image).stream().noneMatch(entry -> entry.address() == 0x10));
    }

    @Test
    void resolvesAsmediaVeneersWithExplicitBankIdentity() {
        final byte[] image = new byte[0x9000];
        final byte[] table = HexFormat.of().parseHex(
                "c0087403c0e0c082c08375080a75960022"
                + "c0087403c0e0c082c08375081b75960122"
                + "90810061009082006111");
        System.arraycopy(table, 0, image, 0x300, table.length);
        assertEquals(List.of(
                new AsmediaBankCalls.Veneer(0x322, 0x300, 0, 0x8100),
                new AsmediaBankCalls.Veneer(0x327, 0x311, 1, 0x8200)),
                AsmediaBankCalls.discover(image));
        image[0x30c] = 0x0b;
        assertTrue(AsmediaBankCalls.discover(image).isEmpty());
        image[0x30c] = 0x0a;
        image[0x328] = 0x70;
        assertThrows(IllegalArgumentException.class, () -> AsmediaBankCalls.discover(image));
    }

    @Test
    void recognizesReturningIndirectRamTransfers() {
        final byte[] image = HexFormat.of().parseHex("ecf608edf608eef608eff622e7fc09e7fd22");
        assertTrue(KeilRuntime.ramTransfers(image).contains(new KeilRuntime.RamTransfer(0, 4, 0, false, 12)));
        assertTrue(KeilRuntime.ramTransfers(image).contains(new KeilRuntime.RamTransfer(12, 2, 1, true, 6)));
        assertTrue(KeilRuntime.ramTransfers(HexFormat.of().parseHex("e6f808e6f922")).stream()
                .noneMatch(entry -> entry.address() == 0));
        assertTrue(KeilRuntime.ramTransfers(HexFormat.of().parseHex("ecf608ecf622")).stream()
                .noneMatch(entry -> entry.address() == 0));
    }

    @Test
    void provesGenericPointerHelperAndItsTailTarget() {
        final byte[] image = new byte[128];
        final HexFormat hex = HexFormat.of();
        final byte[] generic = hex.parseHex("bb010689828a83f0225002f722bbfe02f32250fd020040");
        final byte[] extended = hex.parseHex("89828a838b93159353937fbb80005001f075930022");
        System.arraycopy(generic, 0, image, 0x10, generic.length);
        System.arraycopy(extended, 0, image, 0x40, extended.length);
        assertTrue(KeilRuntime.returningHelpers(image).contains(new KeilRuntime.ReturningHelper(0x10, generic.length)));
        assertTrue(KeilRuntime.returningHelpers(image).contains(new KeilRuntime.ReturningHelper(0x40, extended.length)));
        image[0x40 + extended.length - 1] = 0;
        assertTrue(KeilRuntime.returningHelpers(image).stream().noneMatch(entry -> entry.address() == 0x10));
    }

    @Test
    void provesGenericPointerLoadAndSimpleMovxReturn() {
        final byte[] image = new byte[128];
        final HexFormat hex = HexFormat.of();
        final byte[] generic = hex.parseHex("bb010689828a83e0225002e722bbfe02e322400789828a83e49322020040");
        final byte[] extended = hex.parseHex("89828a838b93159353937fbb80005005e075930022e49375930022");
        final byte[] movx = hex.parseHex("e0fca3e0fda322");
        System.arraycopy(generic, 0, image, 0x10, generic.length);
        System.arraycopy(extended, 0, image, 0x40, extended.length);
        System.arraycopy(movx, 0, image, 0x60, movx.length);
        assertTrue(KeilRuntime.returningHelpers(image).contains(new KeilRuntime.ReturningHelper(0x10, generic.length)));
        assertTrue(KeilRuntime.returningHelpers(image).contains(new KeilRuntime.ReturningHelper(0x40, extended.length)));
        assertTrue(KeilRuntime.returningHelpers(image).contains(new KeilRuntime.ReturningHelper(0x60, movx.length)));
        image[0x10 + 3] ^= 1;
        assertTrue(KeilRuntime.returningHelpers(image).stream().noneMatch(entry -> entry.address() == 0x10));
    }
}
