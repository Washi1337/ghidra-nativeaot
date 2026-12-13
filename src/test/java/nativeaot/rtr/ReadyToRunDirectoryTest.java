package nativeaot.rtr;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.StubMemory;
import nativeaot.Constants;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class ReadyToRunDirectoryTest {
    private static ByteBuffer directory(int count, int entrySize, int entryType, int rowBytes) {
        var bytes = ByteBuffer.allocate(16 + rowBytes).order(ByteOrder.LITTLE_ENDIAN);
        bytes.putInt(Constants.READY_TO_RUN_SIGNATURE);
        bytes.putShort((short) 9);
        bytes.putShort((short) 1);
        bytes.putInt(0);
        bytes.putShort((short) count);
        bytes.put((byte) entrySize);
        bytes.put((byte) entryType);
        return bytes;
    }

    private static boolean discover(ByteBuffer bytes) throws MemoryAccessException {
        var memory = new StubMemory() {
            @Override
            public int getInt(Address address) {
                return bytes.getInt((int) address.getOffset());
            }

            @Override
            public short getShort(Address address) {
                return bytes.getShort((int) address.getOffset());
            }

            @Override
            public byte getByte(Address address) {
                return bytes.get((int) address.getOffset());
            }
        };
        var start = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0).getAddress(0);
        return SignatureReadyToRunLocator.isLikelyValidRtrHeader(memory, start);
    }

    @Test
    public void acceptsSupportedLayoutIncludingSectionLimit() throws Exception {
        for (int count : new int[]{0, 1, 80}) {
            var bytes = directory(count, 24, 1, count * 24);
            assertTrue(discover(bytes));
            var reader = new BinaryReader(new ByteArrayProvider(bytes.array()), true);
            assertEquals(count, new ReadyToRunDirectory(reader).getSectionCount());
        }
    }

    private static void assertRejected(ByteBuffer bytes) throws MemoryAccessException {
        assertFalse(discover(bytes));
        var reader = new BinaryReader(new ByteArrayProvider(bytes.array()), true);
        assertThrows(IOException.class, () -> new ReadyToRunDirectory(reader));
        assertEquals(16, reader.getPointerIndex());
    }

    @Test
    public void rejectsOversizedUnsignedSectionCountsBeforeReadingRows() throws MemoryAccessException {
        for (int count : new int[]{81, 257, 32769}) {
            assertRejected(directory(count, 24, 1, 0));
        }
    }

    @Test
    public void rejectsUnsupportedEntrySizeAndTypeEvenWithEnoughRowBytes() throws MemoryAccessException {
        assertRejected(directory(1, 16, 1, 24));
        assertRejected(directory(1, 24, 2, 24));
    }
}
