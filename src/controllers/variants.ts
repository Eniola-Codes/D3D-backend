import { Request, Response, NextFunction } from 'express';
import Product from '../models/products';
import Variant from '../models/variants';
import {
  PRODUCT_NOT_FOUND,
  VARIANT_CREATED_SUCCESSFULLY,
  VARIANT_UPDATED_SUCCESSFULLY,
  VARIANTS_FETCHED_SUCCESSFULLY,
  VARIANT_FETCHED_SUCCESSFULLY,
  VARIANT_NOT_FOUND,
} from '../lib/constants/messages';
import { generateHandle } from '../lib/utils/product';
import {
  findMatchingVariant,
  getVariantHandleSource,
  normalizeVariantImages,
  syncProductVariantState,
} from '../lib/utils/variant';

export const createVariant = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req.user as { id: string }).id;
    const { sku, price, url, inStock, images, options, product } = req.body;

    if (!sku) {
      return res.status(400).json({ message: 'SKU is required.' });
    }

    const productDocument = await Product.findOne({ _id: product, user: userId });
    if (!productDocument) {
      res.status(404).json({ message: 'Product does not exist.' });
      return;
    }

    const existingVariants = await Variant.find({ product: productDocument._id });
    const matchingVariant = findMatchingVariant(existingVariants, options);

    if (matchingVariant) {
      const normalizedImages = await normalizeVariantImages(images, matchingVariant.handle);

      matchingVariant.sku = sku;
      matchingVariant.price = price;
      matchingVariant.url = url;
      matchingVariant.inStock = inStock;
      matchingVariant.images = normalizedImages;
      matchingVariant.options = options;
      await matchingVariant.save();

      await syncProductVariantState(
        productDocument._id.toString(),
        productDocument.options,
        options
      );

      return res.status(200).json({
        variant: matchingVariant,
        message: VARIANT_UPDATED_SUCCESSFULLY,
      });
    }

    const handle = generateHandle(productDocument.handle, getVariantHandleSource(options) || sku);
    const normalizedImages = await normalizeVariantImages(images, handle);

    const variantDocument = await Variant.create({
      handle,
      sku,
      price,
      url,
      inStock,
      images: normalizedImages,
      options,
      product: productDocument._id,
    });

    await Product.findByIdAndUpdate(productDocument._id, {
      $addToSet: { variants: variantDocument._id },
    });
    await syncProductVariantState(productDocument._id.toString(), productDocument.options, options);

    res.status(201).json({
      variant: variantDocument,
      message: VARIANT_CREATED_SUCCESSFULLY,
    });
  } catch (err: any) {
    if (!err.statusCode) err.statusCode = 500;
    next(err);
  }
};

export const getVariants = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req.user as { id: string }).id;
    const { handle } = req.body;

    if (!handle) {
      return res.status(400).json({ message: 'Product handle is required.' });
    }

    const productDocument = await Product.findOne({
      handle: String(handle).toLowerCase(),
      user: userId,
    })
      .select('_id')
      .lean();
    if (!productDocument) {
      return res.status(404).json({ message: PRODUCT_NOT_FOUND });
    }

    const variants = await Variant.find({ product: productDocument._id })
      .sort({ createdAt: -1 })
      .lean();

    res.status(200).json({
      variants,
      message: VARIANTS_FETCHED_SUCCESSFULLY,
    });
  } catch (err: any) {
    if (!err.statusCode) err.statusCode = 500;
    next(err);
  }
};

export const getVariant = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req.user as { id: string }).id;
    const { handle } = req.params;

    const product = await Product.findOne({
      handle: handle.toString().toLowerCase(),
      user: userId,
    })
      .select('_id')
      .lean();
    if (!product) {
      return res.status(404).json({ message: PRODUCT_NOT_FOUND });
    }

    const parsedOptions = Object.entries(req.query).map(([title, value]) => ({
      title,
      value: String(value),
    }));

    const variants = await Variant.find({ product: product._id }).sort({ createdAt: 1 }).lean();

    const variant =
      parsedOptions.length > 0 ? findMatchingVariant(variants, parsedOptions) : variants[0];

    if (!variant) {
      return res.status(400).json({ message: VARIANT_NOT_FOUND });
    }

    res.status(200).json({
      variant,
      message: VARIANT_FETCHED_SUCCESSFULLY,
    });
  } catch (err: any) {
    if (!err.statusCode) err.statusCode = 500;
    next(err);
  }
};
