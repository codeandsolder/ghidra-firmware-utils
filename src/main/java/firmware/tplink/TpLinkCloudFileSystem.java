package firmware.tplink;

import java.io.IOException;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.ByteProviderWrapper;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemIndexHelper;
import ghidra.formats.gfilesystem.FileSystemRefManager;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.util.task.TaskMonitor;

@FileSystemInfo(type = "tplinkcloud", description = "TP-Link Cloud SafeLoader", factory = TpLinkCloudFileSystemFactory.class)
public final class TpLinkCloudFileSystem implements GFileSystem {
	private final FSRLRoot root;
	private final FileSystemIndexHelper<CloudFirmware.Region> index;
	private final FileSystemRefManager refs = new FileSystemRefManager(this);
	private ByteProvider decoded;

	TpLinkCloudFileSystem(FSRLRoot root) {
		this.root = root;
		index = new FileSystemIndexHelper<>(this, root);
	}

	void mount(ByteProvider provider) throws IOException {
		decoded = provider;
		for (CloudFirmware.Region region : CloudFirmware.regions(provider)) {
			index.storeFileWithParent(region.name(), null, -1, false, region.length(), region);
		}
	}

	@Override public GFile lookup(String path) { return index.lookup(path); }
	@Override public FSRLRoot getFSRL() { return root; }
	@Override public List<GFile> getListing(GFile directory) { return index.getListing(directory); }
	@Override public String getName() { return root.getContainer().getName(); }
	@Override public FileSystemRefManager getRefManager() { return refs; }
	@Override public boolean isClosed() { return decoded == null; }

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		CloudFirmware.Region region = index.getMetadata(file);
		if (decoded == null || region == null) {
			throw new IOException("Unknown file or closed Cloud filesystem");
		}
		return new ByteProviderWrapper(decoded, region.offset(), region.length(), file.getFSRL());
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		return FileAttributes.EMPTY;
	}

	@Override
	public void close() throws IOException {
		refs.onClose();
		try {
			if (decoded != null) {
				decoded.close();
			}
		} finally {
			decoded = null;
			index.clear();
		}
	}
}
