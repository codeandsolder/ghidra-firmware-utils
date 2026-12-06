package firmware.ubi;

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class UbiVolumeFileSystemFactory implements
		GFileSystemFactoryByteProvider<UbiVolumeFileSystem>, GFileSystemProbeByteProvider {
	@Override
	public boolean probe(ByteProvider provider, FileSystemService service, TaskMonitor monitor) throws IOException {
		return UbiImage.probe(provider);
	}

	@Override
	public UbiVolumeFileSystem create(FSRLRoot root, ByteProvider provider,
			FileSystemService service, TaskMonitor monitor) throws IOException, CancelledException {
		UbiVolumeFileSystem fs = new UbiVolumeFileSystem(root);
		boolean mounted = false;
		try {
			fs.mount(provider, monitor);
			mounted = true;
			return fs;
		} finally {
			if (!mounted) {
				fs.close();
			}
		}
	}
}
