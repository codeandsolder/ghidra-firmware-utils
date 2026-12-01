package firmware.ubi;

import java.io.IOException;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.RangeMappedByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

@FileSystemInfo(type = "ubivolumes", description = "NAND UBI Volumes", factory = UbiVolumeFileSystemFactory.class)
public final class UbiVolumeFileSystem implements GFileSystem {
	private final FSRLRoot root;
	private final FileSystemIndexHelper<UbiImage.Volume> index;
	private final FileSystemRefManager refs = new FileSystemRefManager(this);
	private ByteProvider provider;

	UbiVolumeFileSystem(FSRLRoot root) {
		this.root = root;
		index = new FileSystemIndexHelper<>(this, root);
	}

	void mount(ByteProvider source, TaskMonitor monitor) throws IOException, CancelledException {
		provider = source;
		for (UbiImage.Volume volume : UbiImage.volumes(source, monitor)) {
			index.storeFileWithParent(volume.name(), null, -1, false, volume.length(), volume);
		}
	}

	@Override public GFile lookup(String path) { return index.lookup(path); }
	@Override public FSRLRoot getFSRL() { return root; }
	@Override public List<GFile> getListing(GFile directory) { return index.getListing(directory); }
	@Override public String getName() { return root.getContainer().getName(); }
	@Override public FileSystemRefManager getRefManager() { return refs; }
	@Override public boolean isClosed() { return provider == null; }

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		UbiImage.Volume volume = index.getMetadata(file);
		if (provider == null || volume == null) {
			throw new IOException("Unknown file or closed UBI filesystem");
		}
		RangeMappedByteProvider mapped = new RangeMappedByteProvider(provider, file.getFSRL());
		for (UbiImage.Extent extent : volume.extents()) {
			mapped.addRange(extent.offset(), extent.length());
		}
		return mapped;
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		return FileAttributes.EMPTY;
	}

	@Override
	public void close() throws IOException {
		refs.onClose();
		try {
			if (provider != null) {
				provider.close();
			}
		} finally {
			provider = null;
			index.clear();
		}
	}
}
