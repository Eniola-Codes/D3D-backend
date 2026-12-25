import { IVariantOption } from '../../types/products';
import { resolveImageUrl } from './product';
import Variant from '../../models/variants';
import Product from '../../models/products';

export const normalizeVariantImages = async (images: string[] | undefined, handle: string) => {
  const uniqueImages = [...new Set((images ?? []) as string[])];
  const normalizedImages: string[] = [];

  for (const image of uniqueImages) {
    normalizedImages.push(await resolveImageUrl(image, handle, 'product'));
  }

  return normalizedImages;
};

export const syncProductVariantState = async (
  productId: string,
  productOptions: IVariantOption[][] | undefined,
  variantOptions: IVariantOption[] | undefined
) => {
  const variants = await Variant.find({ product: productId }).select('price').lean();
  const priceRange = getPriceRangeFromVariants(variants);
  const updatedOptions = getUpdatedProductOptions(productOptions, variantOptions);

  await Product.findByIdAndUpdate(productId, {
    $set: {
      options: updatedOptions,
      ...(priceRange ? { priceRange } : {}),
    },
  });
};

const normalizeVariantOptionsKey = (variantOptions: IVariantOption[] | undefined): string =>
  (variantOptions ?? [])
    .filter(option => option?.title && option.value != null && option.value !== '')
    .map(option => `${option.title.toLowerCase()}:${option.value.toLowerCase()}`)
    .sort()
    .join('|');

const sanitizeVariantOptions = (variantOptions: IVariantOption[] | undefined): IVariantOption[] => {
  return (variantOptions ?? []).filter(
    option => option?.title && option.value != null && option.value !== ''
  );
};

export const getVariantHandleSource = (variantOptions: IVariantOption[] | undefined): string => {
  return sanitizeVariantOptions(variantOptions)
    .map(option => option.value.toLowerCase())
    .join('-');
};

export const getUpdatedProductOptions = (
  current: IVariantOption[][] | undefined,
  variantOptions: IVariantOption[] | undefined
): IVariantOption[][] => {
  const options = [...(current ?? [])];
  const incomingKey = normalizeVariantOptionsKey(variantOptions);
  if (!incomingKey) return options;

  const combination = sanitizeVariantOptions(variantOptions);
  const existingIndex = options.findIndex(
    existing => normalizeVariantOptionsKey(existing) === incomingKey
  );

  if (existingIndex >= 0) {
    options[existingIndex] = combination;
    return options;
  }

  return [...options, combination];
};

export const getPriceRangeFromVariants = (
  variants: { price?: number }[]
): { minVariantPrice: number; maxVariantPrice: number } | undefined => {
  const prices = variants
    .map(variant => variant.price)
    .filter((price): price is number => typeof price === 'number');

  if (prices.length === 0) return undefined;

  return {
    minVariantPrice: Math.min(...prices),
    maxVariantPrice: Math.max(...prices),
  };
};

export const findMatchingVariant = <T extends { options?: IVariantOption[] }>(
  existingVariants: T[],
  variantOptions: IVariantOption[] | undefined
): T | undefined => {
  const incomingKey = normalizeVariantOptionsKey(variantOptions);
  if (!incomingKey) return undefined;

  return existingVariants.find(
    variant => normalizeVariantOptionsKey(variant.options) === incomingKey
  );
};

export const hasMatchingVariantOptions = (
  existingVariants: { options?: IVariantOption[] }[],
  variantOptions: IVariantOption[] | undefined
): boolean => Boolean(findMatchingVariant(existingVariants, variantOptions));
